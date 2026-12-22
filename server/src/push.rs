use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::db::Database;

#[derive(Debug, Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

pub struct PushService {
    client: reqwest::Client,
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
    access_token: Mutex<Option<(String, Instant)>>,
    last_push: Mutex<HashMap<i64, Instant>>,
}

impl PushService {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
        let account: ServiceAccount = serde_json::from_slice(&bytes)
            .map_err(|error| format!("parse {}: {error}", path.display()))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|error| format!("build FCM client: {error}"))?;
        Ok(Self {
            client,
            project_id: account.project_id,
            client_email: account.client_email,
            private_key: account.private_key,
            token_uri: account.token_uri,
            access_token: Mutex::new(None),
            last_push: Mutex::new(HashMap::new()),
        })
    }

    async fn access_token(&self, force: bool) -> Result<String, String> {
        let mut cached = self.access_token.lock().await;
        if !force {
            if let Some((token, expires)) = cached.as_ref() {
                if *expires > Instant::now() + Duration::from_secs(60) {
                    return Ok(token.clone());
                }
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let claims = Claims {
            iss: &self.client_email,
            scope: "https://www.googleapis.com/auth/firebase.messaging",
            aud: &self.token_uri,
            iat: now,
            exp: now + 3600,
        };
        let key = EncodingKey::from_rsa_pem(self.private_key.as_bytes())
            .map_err(|error| format!("invalid FCM private key: {error}"))?;
        let assertion = encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|error| format!("sign FCM JWT: {error}"))?;
        let response = self
            .client
            .post(&self.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|error| format!("FCM OAuth request: {error}"))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(format!(
                "FCM OAuth {status}: {}",
                body.chars().take(300).collect::<String>()
            ));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|error| format!("FCM OAuth response: {error}"))?;
        let expires = Instant::now() + Duration::from_secs(token.expires_in.saturating_sub(60));
        *cached = Some((token.access_token.clone(), expires));
        Ok(token.access_token)
    }

    pub async fn notify(&self, db: &Database, user_id: i64, from: i64, message_id: &str) {
        let now = Instant::now();
        {
            let mut last = self.last_push.lock().await;
            if last
                .get(&user_id)
                .is_some_and(|previous| now.duration_since(*previous) < Duration::from_secs(20))
            {
                return;
            }
            last.insert(user_id, now);
        }
        let devices = db.push_devices_for_user(user_id).await;
        if devices.is_empty() {
            return;
        }
        let mut access_token = match self.access_token(false).await {
            Ok(token) => token,
            Err(error) => {
                eprintln!("{error}");
                return;
            }
        };
        for (token, provider) in devices {
            if provider != "fcm" {
                continue;
            }
            let mut refreshed = false;
            loop {
                let body = json!({
                    "message": {
                        "token": token,
                        "notification": {
                            "title": "ToChat",
                            "body": "New message"
                        },
                        "data": {
                            "type": "message",
                            "from": from.to_string(),
                            "message_id": message_id
                        },
                        "android": {
                            "priority": "high"
                        }
                    }
                });
                let response = self
                    .client
                    .post(format!(
                        "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                        self.project_id
                    ))
                    .bearer_auth(&access_token)
                    .json(&body)
                    .send()
                    .await;
                let Ok(response) = response else {
                    break;
                };
                let status = response.status();
                if status.is_success() {
                    break;
                }
                let text = response.text().await.unwrap_or_default();
                if status.as_u16() == 401 && !refreshed {
                    refreshed = true;
                    if let Ok(token) = self.access_token(true).await {
                        access_token = token;
                        continue;
                    }
                }
                if status.as_u16() == 404 || status.as_u16() == 410 {
                    db.delete_push_device(&token).await;
                } else {
                    eprintln!(
                        "FCM send failed for {}: {} {}",
                        token,
                        status,
                        text.chars().take(300).collect::<String>()
                    );
                }
                break;
            }
        }
    }
}
