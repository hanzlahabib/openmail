//! openmail-remote: the hardened HTTPS front for the MCP service.
pub mod auth;
pub mod http;
pub mod mcp;
pub mod tls;
pub mod upload;

pub use upload::upload_router;
