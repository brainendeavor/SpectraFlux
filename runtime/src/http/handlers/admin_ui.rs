//! Quarantined embedded Admin UI assets & handlers (disposable leaf for Unified Console migration).
//!
//! All control-plane capabilities live under `/admin/api/v1/*` (`handlers::admin`).
//! This module only serves the legacy standalone HTML dashboard and favicon and can be
//! deleted or disabled via `admin.enable_ui = false` once the external Unified Admin UI takes over.

use super::{html_response, svg_response};
use http_body_util::Full;
use hyper::{Response, StatusCode};

pub const ADMIN_HTML: &str = include_str!("../assets/admin.html");
pub const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");

pub fn handle_dashboard() -> Response<Full<bytes::Bytes>> {
    html_response(StatusCode::OK, ADMIN_HTML)
}

pub fn handle_favicon() -> Response<Full<bytes::Bytes>> {
    svg_response(StatusCode::OK, FAVICON_SVG)
}
