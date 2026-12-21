use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::db::ApprovalOutcome;
use crate::state::AppState;
use crate::util::now_ms;

const ADMIN_HTML: &str = include_str!("admin.html");

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn token_matches(expected: &str, presented: &str) -> bool {
    let expected = expected.as_bytes();
    let presented = presented.as_bytes();
    if expected.len() != presented.len() || expected.is_empty() {
        return false;
    }
    expected
        .iter()
        .zip(presented)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn authorized(headers: &HeaderMap, state: &AppState) -> Option<Response> {
    let Some(expected) = state.admin_token.as_deref() else {
        return Some(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin approval is disabled on this server",
        ));
    };
    let Some(presented) = headers
        .get("x-tochat-admin")
        .and_then(|value| value.to_str().ok())
    else {
        return Some(error(StatusCode::UNAUTHORIZED, "missing admin token"));
    };
    if token_matches(expected, presented) {
        None
    } else {
        Some(error(StatusCode::UNAUTHORIZED, "invalid admin token"))
    }
}

pub async fn page() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], Html(ADMIN_HTML))
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = authorized(&headers, &state) {
        return response;
    }
    let registrations = state.db.list_registrations(now_ms()).await;
    let items: Vec<_> = registrations
        .into_iter()
        .map(|request| {
            json!({
                "id": request.id,
                "username": request.username,
                "note": request.note,
                "created_at": request.created_at,
            })
        })
        .collect();
    Json(json!({ "registrations": items })).into_response()
}

pub async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Some(response) = authorized(&headers, &state) {
        return response;
    }
    match state.db.approve_registration(id).await {
        Ok(ApprovalOutcome::Approved(username)) => {
            Json(json!({ "status": "approved", "username": username })).into_response()
        }
        Ok(ApprovalOutcome::NotFound) => {
            error(StatusCode::NOT_FOUND, "registration request not found")
        }
        Ok(ApprovalOutcome::UsernameTaken) => {
            error(StatusCode::CONFLICT, "username is already registered")
        }
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not approve the registration",
        ),
    }
}

pub async fn reject(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Some(response) = authorized(&headers, &state) {
        return response;
    }
    if state.db.reject_registration(id).await {
        Json(json!({ "status": "rejected" })).into_response()
    } else {
        error(StatusCode::NOT_FOUND, "registration request not found")
    }
}

pub async fn reject_all(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = authorized(&headers, &state) {
        return response;
    }
    let removed = state.db.reject_all_registrations().await;
    Json(json!({ "status": "rejected", "removed": removed })).into_response()
}

#[cfg(test)]
mod tests {
    use super::token_matches;

    #[test]
    fn token_comparison_requires_an_exact_nonempty_match() {
        assert!(token_matches("secret", "secret"));
        assert!(!token_matches("secret", "secreT"));
        assert!(!token_matches("secret", "secret "));
        assert!(!token_matches("", ""));
        assert!(!token_matches("secret", ""));
    }
}
