// src/web/api_error.rs

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

use crate::domain::RepositoryError;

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
