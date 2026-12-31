// src/web/api_error.rs

#![forbid(unsafe_code)]

use axum::{
    http::{header, StatusCode},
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
    /// with a uniform static message so untrusted input is not reflected and internal errors stay opaque.
    #[must_use]
    pub fn from_audit_error(domain: &str, err: AuditError) -> Self {
        match err {
            AuditError::InvalidDomain(_) => Self::BadRequest(
                "domain must be a valid publicly delegable RFC-1123 hostname (e.g., viettel.vn)"
                    .to_string(),
            ),
            other => Self::Internal(format!("audit engine failed for {domain}: {other}")),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn sanitize_client_error_text(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(240).collect()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, sanitize_client_error_text(msg)),
            Self::NotFound(domain) => {
                let safe_domain = sanitize_client_error_text(domain);
                tracing::debug!(
                    domain = %safe_domain,
                    "requested audit dossier not found in repository"
                );
                (
                    StatusCode::NOT_FOUND,
                    "requested audit dossier not found; run POST /api/audit first".to_string(),
                )
            }
            Self::StorageUnavailable(err) => {
                tracing::error!(error = %err, "repository backend failure");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "storage backend temporarily unavailable".to_string(),
                )
            }
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "internal api error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
        };

        (
            status,
            [(header::CACHE_CONTROL, "no-store, max-age=0")],
            Json(ErrorBody { error: message }),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    #[tokio::test]
    async fn malformed_domain_maps_to_400_bad_request_instead_of_500() {
        let payload = "<script>alert(1)</script>";
        let err = ApiError::from_audit_error(payload, AuditError::InvalidDomain(payload.into()));
        assert!(matches!(err, ApiError::BadRequest(_)));
        let res = err.into_response();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            res.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, max-age=0")
        );
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("<script>"));

        let nf = ApiError::NotFound(payload.into()).into_response();
        assert_eq!(nf.status(), StatusCode::NOT_FOUND);
        let nf_bytes = nf.into_body().collect().await.unwrap().to_bytes();
        assert!(!std::str::from_utf8(&nf_bytes).unwrap().contains("<script>"));

        let net_err =
            ApiError::from_audit_error("vnpt.vn", AuditError::Timeout("5000ms".to_string()));
        assert!(matches!(net_err, ApiError::Internal(_)));
        assert_eq!(
            net_err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
