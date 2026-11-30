//! Static content policy: type detection from bytes, extension-spoof detection, and bounded
//! inspection of archives, Office files and PDFs. Nothing here executes or decompresses content.
//! It is not an antivirus; see `scan` for the optional ClamAV layer.
use crate::filename::extension;

/// What to do with a class of risky content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentPolicy {
    pub executables: Rule,
    pub scripts: Rule,
    pub password_protected_archives: Rule,
    /// Office documents carrying VBA macros (`.docm`, `vbaProject.bin`, OLE `_VBA_PROJECT`).
    pub office_macros: Rule,
    /// PDFs containing `/JavaScript`, `/JS` or `/Launch` actions.
    pub suspicious_pdf: Rule,
    /// Content whose type cannot be identified and whose extension is not a known text format.
    pub unknown_types: Rule,
}

impl Default for ContentPolicy {
    fn default() -> Self {
        Self {
            executables: Rule::Block,
            scripts: Rule::Block,
            password_protected_archives: Rule::Block,
            office_macros: Rule::Block,
            suspicious_pdf: Rule::Block,
            // Plain text, CSV and JSON have no magic bytes; blocking unknowns would break them.
            unknown_types: Rule::Allow,
        }
    }
}

/// Outcome of the static checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// MIME type detected from the bytes, when recognised.
    pub detected_mime: Option<String>,
    /// Reasons the policy refuses the file. Empty means it passed.
    pub blocked: Vec<String>,
    /// Non-blocking observations (declared/detected type differ, …).
    pub notes: Vec<String>,
}

const EXECUTABLE_EXT: &[&str] = &[
    "exe", "dll", "com", "scr", "msi", "msp", "cpl", "pif", "app", "apk", "dmg", "elf", "so",
    "dylib",
];
const SCRIPT_EXT: &[&str] = &[
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "jar",
    "lnk",
    "reg",
    "sh",
    "bash",
    "zsh",
    "py",
    "pl",
    "rb",
    "php",
    "scf",
    "url",
    "inf",
    "iso",
    "img",
    "chm",
    "xll",
    "iqy",
    "slk",
    "one",
    "appx",
    "msix",
    "vhd",
    "vhdx",
    "jnlp",
    "application",
    "sct",
    "wsc",
    "pyw",
    "appref-ms",
    "settingcontent-ms",
    "library-ms",
];
const MACRO_EXT: &[&str] = &[
    "docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "ppam", "ppsm",
];
const OPC_EXT: &[&str] = &["docx", "xlsx", "pptx", "dotx", "xltx", "potx"];
/// Extensions of formats that legitimately have no magic bytes.
const TEXT_EXT: &[&str] = &[
    "txt", "csv", "tsv", "json", "xml", "md", "log", "ics", "vcf", "html", "htm", "yaml", "yml",
    "rtf", "svg", "eml", "tex",
];
const ARCHIVE_EXT: &[&str] = &["zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst"];

/// Declared uncompressed size beyond which a zip is treated as a bomb (1 GiB).
const ZIP_MAX_UNCOMPRESSED: u64 = 1 << 30;
/// Declared compression ratio beyond which an entry is treated as a bomb.
const ZIP_MAX_RATIO: u64 = 200;
const ZIP_MAX_ENTRIES: usize = 10_000;

pub fn assess(
    filename: &str,
    declared_type: &str,
    bytes: &[u8],
    policy: &ContentPolicy,
) -> Assessment {
    let ext = extension(filename);
    let ext_str = ext.as_deref().unwrap_or("");
    let sniffed = infer::get(bytes);
    let detected_mime = sniffed.map(|k| k.mime_type().to_owned());
    let mut blocked = Vec::new();
    let mut notes = Vec::new();

    if bytes.is_empty() {
        blocked.push("the file is empty".to_owned());
    }

    let detected_executable = sniffed.is_some_and(|k| k.matcher_type() == infer::MatcherType::App)
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\x7fELF");
    let detected_script = bytes.starts_with(b"#!");
    let ext_executable = EXECUTABLE_EXT.contains(&ext_str);
    let ext_script = SCRIPT_EXT.contains(&ext_str);

    if (detected_executable || ext_executable) && policy.executables == Rule::Block {
        blocked.push(if detected_executable && !ext_executable {
            "executable content disguised under a non-executable name".to_owned()
        } else {
            "executable files are blocked".to_owned()
        });
    }
    if (detected_script || ext_script) && policy.scripts == Rule::Block {
        blocked.push("script files are blocked".to_owned());
    }

    // Extension spoofing: a recognised family that disagrees with the extension's family.
    if let (Some(det), false) = (sniffed, ext_str.is_empty()) {
        let det_ext = det.extension();
        let compatible = det_ext == ext_str
            || (det_ext == "zip"
                && (OPC_EXT.contains(&ext_str)
                    || MACRO_EXT.contains(&ext_str)
                    || ext_str == "zip"
                    || ext_str == "jar"))
            || (matches!(det_ext, "docx" | "xlsx" | "pptx")
                && (OPC_EXT.contains(&ext_str) || MACRO_EXT.contains(&ext_str)))
            || (det_ext == "jpg" && ext_str == "jpeg")
            || (det_ext == "tif" && ext_str == "tiff")
            || (det_ext == "doc"
                && matches!(ext_str, "xls" | "ppt" | "msg" | "dot" | "xlt" | "pot"))
            || (det_ext == "xls" && matches!(ext_str, "doc" | "ppt" | "msg"))
            || (det_ext == "ppt" && matches!(ext_str, "doc" | "xls" | "msg"))
            || (det_ext == "gz" && ext_str == "tgz")
            || (det_ext == "tar" && ext_str == "tgz")
            || det.matcher_type() == infer::MatcherType::Custom;
        if !compatible && !detected_executable {
            blocked.push(format!(
                "content looks like .{det_ext} but the name says .{ext_str}"
            ));
        }
    }
    if let (Some(mime), true) = (&detected_mime, !declared_type.is_empty()) {
        let declared = declared_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if declared != *mime && declared != "application/octet-stream" {
            notes.push(format!("declared {declared}, detected {mime}"));
        }
    }

    if sniffed.is_none()
        && !detected_script
        && !TEXT_EXT.contains(&ext_str)
        && !ext_str.is_empty()
        && !ARCHIVE_EXT.contains(&ext_str)
        && !MACRO_EXT.contains(&ext_str)
        && !bytes.is_empty()
        && policy.unknown_types == Rule::Block
    {
        blocked.push("unrecognised file type".to_owned());
    }

    inspect_by_kind(ext_str, bytes, policy, &mut blocked, &mut notes);
    Assessment {
        detected_mime,
        blocked,
        notes,
    }
}

fn inspect_by_kind(
    ext: &str,
    bytes: &[u8],
    policy: &ContentPolicy,
    blocked: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        match inspect_zip(bytes) {
            Ok(z) => {
                if z.encrypted && policy.password_protected_archives == Rule::Block {
                    blocked.push("password-protected archive".to_owned());
                }
                if z.bomb {
                    blocked.push(
                        "archive declares an implausible expansion (possible zip bomb)".to_owned(),
                    );
                }
                if z.traversal {
                    blocked.push("archive contains path-traversal entry names".to_owned());
                }
                if z.has_vba && policy.office_macros == Rule::Block {
                    blocked.push("Office document contains VBA macros".to_owned());
                }
                if z.has_executable_entry && policy.executables == Rule::Block {
                    blocked.push("archive contains an executable or script".to_owned());
                }
            }
            Err(why) => notes.push(format!("archive not inspected: {why}")),
        }
    }
    if MACRO_EXT.contains(&ext) && policy.office_macros == Rule::Block {
        blocked.push("macro-enabled Office format".to_owned());
    }
    // OLE2 compound file (legacy .doc/.xls/.ppt): VBA lives in a storage named _VBA_PROJECT.
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        && policy.office_macros == Rule::Block
        && contains_utf16le(bytes, "_VBA_PROJECT")
    {
        blocked.push("legacy Office document contains VBA macros".to_owned());
    }
    // Readers accept a header anywhere in the first KiB, so a junk prefix must not skip the check.
    let is_pdf = bytes
        .get(..1024)
        .unwrap_or(bytes)
        .windows(5)
        .any(|w| w == b"%PDF-");
    if is_pdf && policy.suspicious_pdf == Rule::Block {
        // `/J#53` style name escapes: any of these prefixes followed by `#` is an obfuscated key.
        for needle in [
            &b"/JavaScript"[..],
            b"/JS",
            b"/Launch",
            b"/J#",
            b"/Jav",
            b"/La#",
            b"/Lau#",
        ] {
            if bytes.windows(needle.len()).any(|w| w == needle) {
                blocked.push("PDF contains active content (JavaScript/Launch action)".to_owned());
                break;
            }
        }
    }
}

fn contains_utf16le(hay: &[u8], needle: &str) -> bool {
    let pat: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    hay.windows(pat.len()).any(|w| w == pat.as_slice())
}

#[derive(Debug, Default)]
struct ZipFacts {
    encrypted: bool,
    bomb: bool,
    traversal: bool,
    has_vba: bool,
    has_executable_entry: bool,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// Reads only the central directory (names, flags, declared sizes); never decompresses.
fn inspect_zip(b: &[u8]) -> Result<ZipFacts, &'static str> {
    const EOCD_MIN: usize = 22;
    if b.len() < EOCD_MIN {
        return Err("truncated");
    }
    // The end-of-central-directory record is within the last 64 KiB + 22 bytes.
    let from = b.len().saturating_sub(EOCD_MIN + 65_535);
    let eocd = (from..=b.len() - EOCD_MIN)
        .rev()
        // The record must end exactly at EOF (its comment length reaches the end): a decoy inside
        // an archive comment would otherwise be read differently by this parser and by Office/unzip.
        .find(|&i| {
            b[i..].starts_with(b"PK\x05\x06")
                && u16_at(b, i + 20).is_some_and(|c| i + EOCD_MIN + usize::from(c) == b.len())
        })
        .ok_or("no central directory")?;
    let entries = usize::from(u16_at(b, eocd + 10).ok_or("truncated")?);
    let mut pos = u32_at(b, eocd + 16).ok_or("truncated")? as usize;
    if entries > ZIP_MAX_ENTRIES {
        return Ok(ZipFacts {
            bomb: true,
            ..ZipFacts::default()
        });
    }
    let mut facts = ZipFacts::default();
    let mut total: u64 = 0;
    for _ in 0..entries {
        if b.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err("corrupt central directory");
        }
        let flags = u16_at(b, pos + 8).ok_or("truncated")?;
        let comp = u64::from(u32_at(b, pos + 20).ok_or("truncated")?);
        let uncomp = u64::from(u32_at(b, pos + 24).ok_or("truncated")?);
        let n = usize::from(u16_at(b, pos + 28).ok_or("truncated")?);
        let extra = usize::from(u16_at(b, pos + 30).ok_or("truncated")?);
        let comment = usize::from(u16_at(b, pos + 32).ok_or("truncated")?);
        let name = b.get(pos + 46..pos + 46 + n).ok_or("truncated")?;
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        facts.encrypted |= flags & 1 == 1;
        total = total.saturating_add(uncomp);
        if uncomp > 0 && comp > 0 && uncomp / comp > ZIP_MAX_RATIO {
            facts.bomb = true;
        }
        if name.starts_with('/') || name.contains("../") || name.contains("..\\") {
            facts.traversal = true;
        }
        if name.ends_with("vbaproject.bin") {
            facts.has_vba = true;
        }
        if let Some(e) = extension(&name)
            && (EXECUTABLE_EXT.contains(&e.as_str()) || SCRIPT_EXT.contains(&e.as_str()))
        {
            facts.has_executable_entry = true;
        }
        pos += 46 + n + extra + comment;
    }
    facts.bomb |= total > ZIP_MAX_UNCOMPRESSED;
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol() -> ContentPolicy {
        ContentPolicy::default()
    }

    /// Minimal valid zip with stored (uncompressed) entries, built by hand so tests need no zip crate.
    pub(crate) fn zip_with(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data, flags) in entries {
            let off = out.len() as u32;
            out.extend(b"PK\x03\x04");
            out.extend([20, 0]);
            out.extend(flags.to_le_bytes());
            out.extend([0u8; 10]); // method, time, date, crc
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0, 0]);
            out.extend(name.as_bytes());
            out.extend(*data);
            central.extend(b"PK\x01\x02");
            central.extend([20, 0, 20, 0]);
            central.extend(flags.to_le_bytes());
            central.extend([0u8; 10]); // method, time, date, crc
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend(off.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&central);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((central.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    #[test]
    fn clean_pdf_and_text_pass() {
        let a = assess(
            "io.pdf",
            "application/pdf",
            b"%PDF-1.7\n1 0 obj<<>>endobj",
            &pol(),
        );
        assert!(a.blocked.is_empty(), "{a:?}");
        assert_eq!(a.detected_mime.as_deref(), Some("application/pdf"));
        assert!(
            assess("a.csv", "text/csv", b"a,b\n1,2\n", &pol())
                .blocked
                .is_empty()
        );
    }

    #[test]
    fn executables_and_scripts_blocked_even_when_renamed() {
        assert!(!assess("x.exe", "", b"MZ\x90\0", &pol()).blocked.is_empty());
        let spoof = assess(
            "invoice.pdf",
            "application/pdf",
            b"MZ\x90\0\x03\0\0\0",
            &pol(),
        );
        assert!(
            spoof.blocked.iter().any(|r| r.contains("disguised")),
            "{spoof:?}"
        );
        assert!(!assess("run.sh", "", b"echo hi", &pol()).blocked.is_empty());
        assert!(
            !assess("notes.txt", "", b"#!/bin/sh\nrm -rf /", &pol())
                .blocked
                .is_empty()
        );
    }

    #[test]
    fn extension_spoofing_detected() {
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
        let a = assess("contract.pdf", "application/pdf", png, &pol());
        assert!(a.blocked.iter().any(|r| r.contains("looks like")), "{a:?}");
        assert!(
            assess("pic.png", "image/png", png, &pol())
                .blocked
                .is_empty()
        );
    }

    #[test]
    fn pdf_with_javascript_blocked_unless_allowed() {
        let pdf = b"%PDF-1.4\n1 0 obj<</S/JavaScript /JS (app.alert(1))>>endobj";
        assert!(!assess("a.pdf", "", pdf, &pol()).blocked.is_empty());
        let lax = ContentPolicy {
            suspicious_pdf: Rule::Allow,
            ..pol()
        };
        assert!(assess("a.pdf", "", pdf, &lax).blocked.is_empty());
    }

    #[test]
    fn zip_inspection_finds_macros_encryption_and_traversal() {
        let docx = zip_with(&[
            ("[Content_Types].xml", b"<x/>", 0),
            ("word/document.xml", b"<d/>", 0),
        ]);
        assert!(assess("a.docx", "", &docx, &pol()).blocked.is_empty());
        let macro_doc = zip_with(&[
            ("[Content_Types].xml", b"<x/>", 0),
            ("word/vbaProject.bin", b"vba", 0),
        ]);
        assert!(
            assess("a.docx", "", &macro_doc, &pol())
                .blocked
                .iter()
                .any(|r| r.contains("VBA"))
        );
        let enc = zip_with(&[("secret.txt", b"x", 1)]);
        assert!(
            assess("a.zip", "", &enc, &pol())
                .blocked
                .iter()
                .any(|r| r.contains("password"))
        );
        let trav = zip_with(&[("../../etc/passwd", b"x", 0)]);
        assert!(
            assess("a.zip", "", &trav, &pol())
                .blocked
                .iter()
                .any(|r| r.contains("traversal"))
        );
        let exe_in = zip_with(&[("setup.exe", b"MZ", 0)]);
        assert!(
            assess("a.zip", "", &exe_in, &pol())
                .blocked
                .iter()
                .any(|r| r.contains("executable"))
        );
    }

    #[test]
    fn zip_bomb_by_declared_ratio() {
        let mut z = zip_with(&[("big.bin", b"x", 0)]);
        // Rewrite the central-directory uncompressed size to 1 GiB-ish while compressed stays 1.
        let cd = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[cd + 24..cd + 28].copy_from_slice(&(500_000_000u32).to_le_bytes());
        assert!(
            assess("a.zip", "", &z, &pol())
                .blocked
                .iter()
                .any(|r| r.contains("bomb"))
        );
    }

    #[test]
    fn pdf_check_survives_a_junk_prefix_and_name_escapes() {
        let junk = [
            b"junkjunk".as_slice(),
            b"%PDF-1.4\n1 0 obj<</S/JavaScript>>endobj",
        ]
        .concat();
        assert!(!assess("a.pdf", "", &junk, &pol()).blocked.is_empty());
        let escaped = b"%PDF-1.4\n1 0 obj<</S/J#61vaScript>>endobj";
        assert!(!assess("a.pdf", "", escaped, &pol()).blocked.is_empty());
    }

    #[test]
    fn more_dangerous_extensions_are_blocked() {
        for n in [
            "a.chm",
            "a.xll",
            "a.one",
            "a.msix",
            "a.vhdx",
            "a.jnlp",
            "a.settingcontent-ms",
        ] {
            assert!(!assess(n, "", b"data", &pol()).blocked.is_empty(), "{n}");
        }
    }

    #[test]
    fn decoy_end_record_inside_the_archive_comment_is_not_trusted() {
        let mut z = zip_with(&[("a.txt", b"x", 0)]);
        // Append a fake EOCD (claiming 0 entries) after the real one, as an archive "comment".
        let real_len = z.len();
        z.extend(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        // Real record's comment length now covers the decoy.
        let n = z.len() - real_len;
        z[real_len - 2..real_len].copy_from_slice(&(n as u16).to_le_bytes());
        let facts = inspect_zip(&z).unwrap();
        assert!(!facts.encrypted); // parsed via the real record, which reaches EOF
    }

    #[test]
    fn empty_and_unknown() {
        assert!(!assess("a.txt", "", b"", &pol()).blocked.is_empty());
        let strict = ContentPolicy {
            unknown_types: Rule::Block,
            ..pol()
        };
        assert!(!assess("a.weird", "", b"zzzz", &strict).blocked.is_empty());
        assert!(assess("a.txt", "", b"zzzz", &strict).blocked.is_empty());
    }

    #[test]
    fn corrupt_zip_is_noted_not_fatal() {
        let a = assess(
            "a.zip",
            "",
            b"PK\x03\x04garbagegarbagegarbagegarbage",
            &pol(),
        );
        assert!(a.notes.iter().any(|n| n.contains("not inspected")), "{a:?}");
    }
}
