pub mod admin;
pub mod admin_ui;
pub mod authn;
pub mod deployer;
pub mod dispatch;
pub mod probes;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{Response, StatusCode};

/// Default maximum HTTP request body size for fluxcell dispatch (10 MB).
pub const MAX_DISPATCH_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Default maximum HTTP request body size for admin/control-plane endpoints (2 MB).
pub const MAX_ADMIN_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Collects a Hyper request body with a hard byte ceiling to prevent OOM DoS.
/// Returns `413 Payload Too Large` when `max_bytes` is exceeded, or `400 Bad Request` on I/O error.
pub async fn collect_limited_body<B>(
    body: B,
    max_bytes: usize,
) -> Result<bytes::Bytes, Response<Full<bytes::Bytes>>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    match Limited::new(body, max_bytes).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) => {
            if e.downcast_ref::<LengthLimitError>().is_some() {
                Err(error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    &format!("Request body exceeds maximum allowed size ({} bytes)", max_bytes),
                ))
            } else {
                Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "BODY_READ_ERROR",
                    &e.to_string(),
                ))
            }
        }
    }
}

pub fn json_response(status: StatusCode, body: impl Into<String>) -> Response<Full<bytes::Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(bytes::Bytes::from(body.into())))
        .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
}

pub fn html_response(status: StatusCode, body: &'static str) -> Response<Full<bytes::Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/html; charset=utf-8")
        .body(Full::new(bytes::Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
}

pub fn svg_response(status: StatusCode, body: &'static str) -> Response<Full<bytes::Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "image/svg+xml")
        .header("Cache-Control", "public, max-age=86400, immutable")
        .body(Full::new(bytes::Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
}

pub fn error_response(status: StatusCode, err_code: &str, message: &str) -> Response<Full<bytes::Bytes>> {
    let payload = serde_json::json!({
        "error": err_code,
        "message": message,
    });
    json_response(status, payload.to_string())
}

pub fn json_response_with_trace(
    status: StatusCode,
    body: impl Into<String>,
    trace_id: &str,
    hlc: Option<&str>,
) -> Response<Full<bytes::Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .header(crate::error_codes::HEADER_TRACE_ID, trace_id);
    if let Some(h) = hlc {
        builder = builder.header(crate::error_codes::HEADER_HLC, h);
    }
    builder
        .body(Full::new(bytes::Bytes::from(body.into())))
        .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
}

pub fn diagnostic_response(
    envelope: crate::error_codes::DiagnosticEnvelope,
) -> Response<Full<bytes::Bytes>> {
    let trace_id = uuid::Uuid::now_v7().to_string();
    let with_trace = envelope.with_trace_id(trace_id.clone());
    let status = StatusCode::from_u16(with_trace.http_status())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .header(
            crate::error_codes::HEADER_DIAGNOSTIC_SCHEMA,
            crate::error_codes::DIAGNOSTIC_ENVELOPE_SCHEMA,
        )
        .header(crate::error_codes::HEADER_ERROR_CODE, with_trace.code())
        .header(crate::error_codes::HEADER_TRACE_ID, trace_id)
        .body(Full::new(bytes::Bytes::from(with_trace.to_json().to_string())))
        .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
}
