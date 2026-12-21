use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::json;

use crate::db::{RegistrationOutcome, MAX_REGISTRATION_NOTE_BYTES};
use crate::state::AppState;
use crate::util::{hash_password, now_ms};

#[derive(Debug, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub note: String,
}

/// Builds a JSON error response.
fn bad(status: StatusCode, err: &str, msg: &str) -> axum::response::Response {
    (status, Json(json!({ "error": err, "message": msg }))).into_response()
}

/// HTTP handler: queues a new user for administrator approval.
pub async fn register(
    State(state): State<AppState>,
    Json(creds): Json<Credentials>,
) -> impl IntoResponse {
    if creds.username.is_empty() || creds.password.is_empty() {
        return bad(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing credentials",
        );
    }
    // The login header is `username:password`, split on the first ':', so a
    // username containing ':' could register but never authenticate.
    if creds.username.contains(':')
        || creds.username.chars().any(char::is_control)
        || creds.username.chars().count() > 64
    {
        return bad(StatusCode::BAD_REQUEST, "bad_request", "invalid username");
    }
    if creds.password.chars().count() > 1024
        || creds.note.len() > MAX_REGISTRATION_NOTE_BYTES
        || creds.note.chars().any(char::is_control)
    {
        return bad(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "password or note is too long",
        );
    }
    let hash = hash_password(&creds.password);
    let note = creds.note.trim();
    match state
        .db
        .create_registration(&creds.username, &hash, note, now_ms())
        .await
    {
        Ok(RegistrationOutcome::Created) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "pending",
                "message": "Registration request sent. Wait for an administrator to approve it."
            })),
        )
            .into_response(),
        Ok(RegistrationOutcome::UsernameTaken) => bad(
            StatusCode::CONFLICT,
            "conflict",
            "username already exists or is already waiting for approval",
        ),
        Ok(RegistrationOutcome::QueueFull) => bad(
            StatusCode::TOO_MANY_REQUESTS,
            "registration_queue_full",
            "too many pending registrations; try again later",
        ),
        Err(_) => bad(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "could not save the registration request",
        ),
    }
}
