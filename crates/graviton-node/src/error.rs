use std::io;

use axum::{
    http::{StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use graviton_proto::{FormatError, api::error_code as code, sign::SignatureError};

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("{0}")]
    Malformed(String),
    #[error("{0}")]
    Unauthenticated(&'static str),
    #[error("{0}")]
    Forbidden(&'static str),
    #[error("{0} not found")]
    NotFound(&'static str),
    #[error("{0}")]
    Conflict(&'static str),
    #[error("no space left for this library")]
    Quota,
    #[error("shard does not match the announced root")]
    RootMismatch,
    #[error("no common protocol version")]
    Version,
    #[error("storage error: {0}")]
    Io(io::Error),
    #[error("index error: {0}")]
    Db(#[from] rusqlite::Error),
}

pub type Result<T, E = NodeError> = std::result::Result<T, E>;

impl From<io::Error> for NodeError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::Quota,
            _ => Self::Io(e),
        }
    }
}

impl From<FormatError> for NodeError {
    fn from(e: FormatError) -> Self {
        Self::Malformed(e.to_string())
    }
}

impl From<SignatureError> for NodeError {
    fn from(e: SignatureError) -> Self {
        match e {
            SignatureError::Format(f) => f.into(),
            _ => Self::Unauthenticated("invalid signature"),
        }
    }
}

impl IntoResponse for NodeError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Malformed(_) => (StatusCode::BAD_REQUEST, code::MALFORMED),
            Self::Unauthenticated(_) => (StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, code::FORBIDDEN),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, code::NOT_FOUND),
            Self::Conflict(_) => (StatusCode::CONFLICT, code::CONFLICT),
            Self::Quota => (StatusCode::PAYLOAD_TOO_LARGE, code::QUOTA),
            Self::RootMismatch => (StatusCode::UNPROCESSABLE_ENTITY, code::ROOT_MISMATCH),
            Self::Version => (StatusCode::UPGRADE_REQUIRED, code::VERSION),
            Self::Io(_) | Self::Db(_) => (StatusCode::INTERNAL_SERVER_ERROR, code::INTERNAL),
        };
        // Internal details belong in the log, not on the wire.
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            log::error!("{self}");
            "internal error".to_owned()
        } else {
            self.to_string()
        };
        let body = serde_json::json!({ "code": code, "message": message }).to_string();
        (status, [(CONTENT_TYPE, "application/json")], body).into_response()
    }
}
