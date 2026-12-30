//! Bootstrap-based explorer UI, embedded into the node binary so the web
//! frontend works without a separate build step or static-file directory.

use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLES: &str = include_str!("../web/styles.css");
const FAVICON: &str = include_str!("../web/favicon.svg");
const BOOTSTRAP_CSS: &str = include_str!("../web/vendor/bootstrap.min.css");
const BOOTSTRAP_JS: &str = include_str!("../web/vendor/bootstrap.bundle.min.js");

fn asset(body: &'static str, content_type: &'static str, cache: &'static str) -> Response {
    let mut response = body.into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub async fn index() -> Response {
    // The HTML shell embeds no secrets and is small; keep it fresh so UI
    // tweaks show up without hard-refreshing.
    asset(INDEX, "text/html; charset=utf-8", "no-cache")
}

pub async fn app_js() -> Response {
    asset(APP_JS, "text/javascript; charset=utf-8", "no-cache")
}

pub async fn styles() -> Response {
    asset(STYLES, "text/css; charset=utf-8", "no-cache")
}

pub async fn favicon() -> Response {
    asset(FAVICON, "image/svg+xml", "public, max-age=86400")
}

pub async fn bootstrap_css() -> Response {
    asset(
        BOOTSTRAP_CSS,
        "text/css; charset=utf-8",
        "public, max-age=31536000, immutable",
    )
}

pub async fn bootstrap_js() -> Response {
    asset(
        BOOTSTRAP_JS,
        "text/javascript; charset=utf-8",
        "public, max-age=31536000, immutable",
    )
}

/// Legacy `/explorer` links keep working; the UI itself lives at `/`.
pub async fn explorer_redirect() -> Redirect {
    Redirect::permanent("/")
}
