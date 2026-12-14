// src/web/api_error.rs

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

use crate::domain::{errors::AuditError, RepositoryError};

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("invalid domain: {0}")]
    BadRequest(String),
    #[error("audit dossier not found for: {0}")]
    NotFound(String),
    #[error("storage backend unavailable")]
    StorageUnavailable(#[from] RepositoryError),
    #[error("internal server error: {0}")]
    Internal(String),
}

impl ApiError {
    /// Maps client input errors (`AuditError::InvalidDomain`, e.g. `"vnptvn"`) to `400 Bad Request`
    /// so user typos never trigger `500 Internal Server Error` alerts.
    #[must_use]
    pub fn from_audit_error(domain: &str, err: AuditError) -> Self {
        match err {
            AuditError::InvalidDomain(_) => Self::BadRequest(err.to_string()),
            other => Self::Internal(format!("audit engine failed for {domain}: {other}")),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            ApiError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            ApiError::StorageUnavailable(err) => {
                tracing::error!(error = %err, "repository backend failure");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "storage backend temporarily unavailable".to_string(),
                )
            }
            ApiError::Internal(msg) => {
                tracing::error!(error = %msg, "internal api error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
        };

        (status, Json(ErrorBody { error: message })).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_domain_maps_to_400_bad_request_instead_of_500() {
        let err =
            ApiError::from_audit_error("vnptvn", AuditError::InvalidDomain("vnptvn".to_string()));
        assert!(matches!(err, ApiError::BadRequest(_)));
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);

        let net_err =
            ApiError::from_audit_error("vnpt.vn", AuditError::Timeout("5000ms".to_string()));
        assert!(matches!(net_err, ApiError::Internal(_)));
        assert_eq!(
            net_err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
