//! Static hosting for the installable web client ("PWA") used on iOS, where
//! native push needs a paid Apple developer account. Everything is embedded in
//! the server binary so a single-binary deploy is enough.

use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use serde_json::json;

use crate::state::AppState;

const INDEX: &str = include_str!("../../client/pwa/index.html");
const APP_JS: &str = include_str!("../../client/pwa/app.js");
const CRYPTO_JS: &str = include_str!("../../client/pwa/crypto.js");
const STYLE: &str = include_str!("../../client/pwa/style.css");
const SW_JS: &str = include_str!("../../client/pwa/sw.js");
const MANIFEST: &str = include_str!("../../client/pwa/manifest.webmanifest");
const ICON_192: &[u8] = include_bytes!("../../client/pwa/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../client/pwa/icon-512.png");

pub async fn redirect() -> Redirect {
    Redirect::permanent("/app/")
}

pub async fn index() -> Response {
    serve("index.html")
}

pub async fn asset(Path(path): Path<String>) -> Response {
    serve(&path)
}

pub async fn vapid(State(state): State<AppState>) -> Response {
    let key = state
        .push
        .as_ref()
        .map(|push| push.web_push_public_key())
        .unwrap_or_default();
    Json(json!({ "key": key })).into_response()
}

fn serve(name: &str) -> Response {
    let (body, content_type, cache): (&[u8], &str, &str) = match name {
        "" | "index.html" => (INDEX.as_bytes(), "text/html; charset=utf-8", "no-cache"),
        "app.js" => (
            APP_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "no-cache",
        ),
        "crypto.js" => (
            CRYPTO_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "no-cache",
        ),
        "style.css" => (STYLE.as_bytes(), "text/css; charset=utf-8", "no-cache"),
        "sw.js" => (
            SW_JS.as_bytes(),
            "text/javascript; charset=utf-8",
            "no-cache",
        ),
        "manifest.webmanifest" => (
            MANIFEST.as_bytes(),
            "application/manifest+json; charset=utf-8",
            "no-cache",
        ),
        "icon-192.png" => (ICON_192, "image/png", "public, max-age=86400"),
        "icon-512.png" => (ICON_512, "image/png", "public, max-age=86400"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let mut response = body.to_vec().into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if name == "sw.js" {
        headers.insert("service-worker-allowed", HeaderValue::from_static("/app/"));
    }
    response
}
