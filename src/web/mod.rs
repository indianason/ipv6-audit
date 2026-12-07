// src/web/mod.rs

pub mod admin_auth;
pub mod api_error;
pub mod handlers;
pub mod router;
pub mod state;

pub use admin_auth::*;
pub use api_error::ApiError;
pub use handlers::*;
pub use router::{build_router, build_router_with_limits, ConcurrencyLimits};
pub use state::AppState;
