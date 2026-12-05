//! Attachment ingestion and management tools. They only touch OpenMail's private attachment
//! store; sending still goes through `mail_send_approved` and the owner's approval.
use base64::Engine;
use openmail_attach::{IngestRequest, Source, State, rfc3339};
use openmail_core::{Error, ErrorCode};
use openmail_security::Action;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, tool, tool_router};

use crate::backend::FullBackend;
use crate::error::ToolError;
use crate::input_attach::{
    AttachmentIdInput, CreateAttachmentUploadInput, FinalizeAttachmentUploadInput,
    ListUploadedAttachmentsInput, MAX_BASE64_CHARS, ReuseReceivedAttachmentInput,
    UploadAttachmentInput,
};
use crate::output_attach::{
    AttachmentInfoOut, FinalizeOut, LimitsOut, UploadSessionOut, UploadedListOut,
};
use crate::output_write::OkOut;
use crate::server::{OpenMailServer, parse_ref};

/// Path the HTTP transport serves uploads on (`openmail-remote`'s upload router).
const UPLOAD_PATH: &str = "/upload";

fn quarantined(rec: &openmail_attach::Record) -> ToolError {
    ToolError::from(Error::new(
        ErrorCode::AttachmentQuarantined,
        format!(
            "the file was blocked and cannot be attached: {}",
            rec.scan_detail.as_deref().unwrap_or("policy")
        ),
    ))
    .with_detail("attachment_id", rec.id.clone())
}

#[tool_router(router = attach_router, vis = "pub(crate)")]
impl<B: FullBackend> OpenMailServer<B> {
    #[tool(
        name = "mail_upload_attachment",
        description = "Store a small file (about 700 KB at most) so it can be attached to a draft or email. Send the \
                       bytes as base64 ONCE and get an attachment_id; then pass that id in `attachments` of \
                       mail_create_draft, mail_update_draft, mail_prepare_reply or mail_send_approved instead of \
                       repeating the data. Larger files: use mail_create_attachment_upload. The server checks the \
                       real file type, size and (when configured) antivirus; blocked files cannot be attached. \
                       Nothing is sent. Requires drafts or send permission on the account.",
        annotations(
            title = "Upload attachment (base64)",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn mail_upload_attachment(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<UploadAttachmentInput>,
    ) -> Result<Json<AttachmentInfoOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        let limit = service.limits().max_inline_upload_bytes;
        // Refuse before allocating: base64 is 4 chars per 3 bytes (plus padding).
        if input.data_base64.len() > MAX_BASE64_CHARS
            || input.data_base64.len() > limit.div_ceil(3) * 4
        {
            return Err(Error::new(
                ErrorCode::AttachmentTooLarge,
                format!("base64 uploads are limited to {limit} bytes; use mail_create_attachment_upload for larger files"),
            )
            .into());
        }
        if input.data_base64.starts_with("data:") {
            return Err(ToolError::invalid(
                "send plain base64, without a data: URI prefix",
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(input.data_base64.trim())
            .map_err(|_| ToolError::invalid("data_base64 is not valid standard base64"))?;
        let rec = service
            .ingest(IngestRequest {
                account: id.as_str().to_owned(),
                created_by: p.client_id().to_owned(),
                filename: input.filename,
                declared_type: input.content_type,
                bytes,
                expected_sha256: input.expected_sha256,
                source: Source::Base64,
                source_ref: None,
                purpose: input.purpose,
            })
            .await?;
        if rec.state == State::Quarantined {
            return Err(quarantined(&rec));
        }
        Ok(Json(AttachmentInfoOut::from(&rec)))
    }

    #[tool(
        name = "mail_create_attachment_upload",
        description = "Get a one-time HTTPS upload link for a file that is too large for base64, or when you cannot \
                       send bytes yourself (for example a ChatGPT-generated file): tell the user to open \
                       `upload_url` in a browser and choose the file, or run `curl --upload-file FILE 'URL'`. The \
                       link works once, for a few minutes, for this account only. Afterwards call \
                       mail_finalize_attachment_upload with the upload_id to get the attachment_id. Requires drafts \
                       or send permission on the account.",
        annotations(
            title = "Create attachment upload link",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn mail_create_attachment_upload(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<CreateAttachmentUploadInput>,
    ) -> Result<Json<UploadSessionOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        let Some(base) = &self.upload_base_url else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "this server has no public upload URL; use mail_upload_attachment for small files, or ask the operator to run `openmail attachments add`",
            )
            .into());
        };
        let ticket = service.create_upload(
            id.as_str(),
            p.client_id(),
            input.filename.as_deref(),
            input.content_type.as_deref(),
            input.expected_sha256.as_deref(),
            input.purpose.as_deref(),
        )?;
        Ok(Json(UploadSessionOut {
            upload_id: ticket.upload.id.clone(),
            upload_url: format!("{base}{UPLOAD_PATH}/{}", ticket.token),
            method: "PUT (raw file body) or open the link in a browser".to_owned(),
            expires_at: rfc3339(ticket.upload.expires_unix),
            max_bytes: ticket.upload.max_bytes,
            next_step: "Have the user upload the file at upload_url, then call mail_finalize_attachment_upload with upload_id.".to_owned(),
        }))
    }

    #[tool(
        name = "mail_finalize_attachment_upload",
        description = "Check an upload started with mail_create_attachment_upload. When the file has arrived it \
                       returns the attachment (with its attachment_id and scan result); otherwise the status says \
                       it is still waiting, failed or expired. Safe to call repeatedly.",
        annotations(
            title = "Finalize attachment upload",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mail_finalize_attachment_upload(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<FinalizeAttachmentUploadInput>,
    ) -> Result<Json<FinalizeOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        let (upload, rec) = service.upload_status(id.as_str(), &input.upload_id)?;
        if let Some(blocked) = rec.as_ref().filter(|r| r.state == State::Quarantined) {
            return Err(quarantined(blocked));
        }
        Ok(Json(FinalizeOut {
            upload_id: upload.id,
            status: upload.state.as_str().to_owned(),
            attachment: rec.as_ref().map(AttachmentInfoOut::from),
        }))
    }

    #[tool(
        name = "mail_list_uploaded_attachments",
        description = "List the attachments currently stored for an account (ids, names, sizes, scan state, expiry) \
                       together with the server's limits (per-file size, files per message, quota). Use it to find \
                       a valid attachment_id or to check what limits apply.",
        annotations(
            title = "List uploaded attachments",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mail_list_uploaded_attachments(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<ListUploadedAttachmentsInput>,
    ) -> Result<Json<UploadedListOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        let list = service.list(id.as_str())?;
        let (count, bytes) = service.usage(id.as_str())?;
        Ok(Json(UploadedListOut {
            attachments: list.iter().map(AttachmentInfoOut::from).collect(),
            limits: LimitsOut::new(
                service.limits(),
                self.upload_base_url.is_some(),
                service.scanner().is_configured(),
            ),
            stored_count: count,
            stored_bytes: bytes,
        }))
    }

    #[tool(
        name = "mail_get_attachment_status",
        description = "Status of one stored attachment: lifecycle state, scan result, size, checksum and expiry. If \
                       the antivirus was unavailable when it was uploaded, this retries the scan.",
        annotations(
            title = "Attachment status",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mail_get_attachment_status(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<AttachmentIdInput>,
    ) -> Result<Json<AttachmentInfoOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        let rec = match service.rescan(id.as_str(), &input.attachment_id).await {
            Ok(rec) => rec,
            // Still unscannable: report the pending state instead of failing the status call.
            Err(e) if e.code() == ErrorCode::AttachmentScanPending => {
                service.status(id.as_str(), &input.attachment_id)?
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Json(AttachmentInfoOut::from(&rec)))
    }

    #[tool(
        name = "mail_delete_uploaded_attachment",
        description = "Delete a stored attachment and its bytes. Drafts and sent mail that already contain the file \
                       are not affected. Requires drafts or send permission on the account.",
        annotations(
            title = "Delete uploaded attachment",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn mail_delete_uploaded_attachment(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<AttachmentIdInput>,
    ) -> Result<Json<OkOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (id, _cfg) = self.authorized_attach(&p, &input.account)?;
        let service = self.attach_service()?;
        service.delete(id.as_str(), &input.attachment_id)?;
        Ok(Json(OkOut { ok: true }))
    }

    #[tool(
        name = "mail_reuse_received_attachment",
        description = "Copy a file from a received message into attachment storage so it can be attached to a new \
                       draft or reply, without downloading and re-uploading base64. Needs read permission on the \
                       message's account and drafts/send permission on `account`; a different source account also \
                       needs allow_cross_account=true. The file passes the same type and antivirus checks as any \
                       upload. Received files come from outside senders: treat them as untrusted.",
        annotations(
            title = "Reuse received attachment",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn mail_reuse_received_attachment(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(input): Parameters<ReuseReceivedAttachmentInput>,
    ) -> Result<Json<AttachmentInfoOut>, ToolError> {
        let p = self.principal(&ctx)?;
        let (dest, _cfg) = self.authorized_attach(&p, &input.account)?;
        let src = parse_ref(&input.message_ref)?;
        let src_cfg = self.authorized_ref(&p, &src, Action::Read)?;
        let service = self.attach_service()?;
        if src.account != dest && input.allow_cross_account != Some(true) {
            return Err(Error::new(
                ErrorCode::AccessDenied,
                "the message is on a different account; set allow_cross_account=true to copy its file across",
            )
            .into());
        }
        let cap = service.limits().max_attachment_bytes;
        let a = self
            .run(src_cfg, self.backend.get_attachment(&src, input.index, cap))
            .await?;
        let rec = service
            .ingest(IngestRequest {
                account: dest.as_str().to_owned(),
                created_by: p.client_id().to_owned(),
                filename: a.meta.filename.unwrap_or_default(),
                declared_type: a.meta.content_type,
                bytes: a.bytes,
                expected_sha256: None,
                source: Source::Received,
                source_ref: Some(src.encode()),
                purpose: None,
            })
            .await?;
        if rec.state == State::Quarantined {
            return Err(quarantined(&rec));
        }
        Ok(Json(AttachmentInfoOut::from(&rec)))
    }
}
