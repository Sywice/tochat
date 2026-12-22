use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes128Gcm, Nonce,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use hkdf::Hkdf;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::db::Database;

const VAPID_PRIVATE_SETTING: &str = "webpush_vapid_private";
// Apple rejects some non-routable domains (e.g. ".local") with 403 BadJwtToken.
const VAPID_SUBJECT: &str = "mailto:admin@example.com";
const WEB_PUSH_TTL_SECONDS: &str = "3600";
const ANDROID_CHANNEL_ID: &str = "tochat_messages";
const WEB_PUSH_RECORD_SIZE: u32 = 4096;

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

#[derive(Debug, Deserialize)]
struct WebPushSubscription {
    endpoint: String,
    keys: WebPushKeys,
}

#[derive(Debug, Deserialize)]
struct WebPushKeys {
    p256dh: String,
    auth: String,
}

enum SendOutcome {
    Delivered,
    Unregistered,
    Failed(String),
}

pub struct FcmAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
    access_token: Mutex<Option<(String, Instant)>>,
}

impl FcmAccount {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
        let account: ServiceAccount = serde_json::from_slice(&bytes)
            .map_err(|error| format!("parse {}: {error}", path.display()))?;
        Ok(Self {
            project_id: account.project_id,
            client_email: account.client_email,
            private_key: account.private_key,
            token_uri: account.token_uri,
            access_token: Mutex::new(None),
        })
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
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
            .client()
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

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_default()
    }
}

pub struct WebPush {
    signing: SigningKey,
    public_uncompressed: Vec<u8>,
}

impl WebPush {
    /// Loads the server's VAPID key pair from the database, creating and
    /// persisting a fresh one on first start.
    pub async fn load_or_create(db: &Database) -> Result<Self, String> {
        let secret = match db
            .get_setting(VAPID_PRIVATE_SETTING)
            .await
            .and_then(|value| hex::decode(value.trim()).ok())
            .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
        {
            Some(secret) => secret,
            None => {
                let mut bytes = [0u8; 32];
                let secret = loop {
                    rand::rng().fill_bytes(&mut bytes);
                    if let Ok(secret) = SecretKey::from_slice(&bytes) {
                        break secret;
                    }
                };
                db.set_setting(VAPID_PRIVATE_SETTING, &hex::encode(secret.to_bytes()))
                    .await;
                secret
            }
        };
        let public = secret.public_key().to_sec1_bytes();
        Ok(Self {
            signing: SigningKey::from(&secret),
            public_uncompressed: public.to_vec(),
        })
    }

    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public_uncompressed)
    }

    fn vapid_header(&self, audience: &str) -> Result<String, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let header = URL_SAFE_NO_PAD.encode(
            json!({ "typ": "JWT", "alg": "ES256" })
                .to_string()
                .as_bytes(),
        );
        let claims = URL_SAFE_NO_PAD.encode(
            json!({
                "aud": audience,
                "exp": now + 12 * 3600,
                "sub": VAPID_SUBJECT,
            })
            .to_string()
            .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let signature: p256::ecdsa::Signature = self.signing.sign(signing_input.as_bytes());
        let jwt = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        Ok(format!(
            "vapid t={jwt}, k={}",
            URL_SAFE_NO_PAD.encode(&self.public_uncompressed)
        ))
    }

    /// RFC 8291 `aes128gcm` encryption of a single push message record.
    fn encrypt(
        &self,
        ua_public: &[u8],
        auth_secret: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        if ua_public.len() != 65 || auth_secret.len() != 16 {
            return Err("invalid subscription keys".into());
        }
        let ua_key = PublicKey::from_sec1_bytes(ua_public)
            .map_err(|_| "invalid subscription public key".to_string())?;
        let mut ephemeral_bytes = [0u8; 32];
        let ephemeral = loop {
            rand::rng().fill_bytes(&mut ephemeral_bytes);
            if let Ok(secret) = SecretKey::from_slice(&ephemeral_bytes) {
                break secret;
            }
        };
        let ephemeral_public = ephemeral.public_key().to_sec1_bytes();
        let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), ua_key.as_affine());
        let shared_bytes = shared.raw_secret_bytes();

        let mut key_info = Vec::with_capacity(144);
        key_info.extend_from_slice(b"WebPush: info\0");
        key_info.extend_from_slice(ua_public);
        key_info.extend_from_slice(&ephemeral_public);
        let mut ikm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(auth_secret), &shared_bytes[..])
            .expand(&key_info, &mut ikm)
            .map_err(|_| "HKDF expand failed".to_string())?;

        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut cek = [0u8; 16];
        hkdf.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
            .map_err(|_| "HKDF expand failed".to_string())?;
        let mut nonce = [0u8; 12];
        hkdf.expand(b"Content-Encoding: nonce\0", &mut nonce)
            .map_err(|_| "HKDF expand failed".to_string())?;

        let mut plaintext = payload.to_vec();
        plaintext.push(0x02); // last-record padding delimiter
        let cipher = Aes128Gcm::new_from_slice(&cek).map_err(|_| "invalid CEK".to_string())?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .map_err(|_| "aes128gcm encryption failed".to_string())?;

        let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len());
        body.extend_from_slice(&salt);
        body.extend_from_slice(&WEB_PUSH_RECORD_SIZE.to_be_bytes());
        body.push(ephemeral_public.len() as u8);
        body.extend_from_slice(&ephemeral_public);
        body.extend_from_slice(&ciphertext);
        Ok(body)
    }

    async fn send(&self, client: &reqwest::Client, token: &str, from: i64) -> SendOutcome {
        let subscription: WebPushSubscription = match serde_json::from_str(token) {
            Ok(subscription) => subscription,
            Err(_) => return SendOutcome::Failed("malformed subscription".into()),
        };
        let Ok(url) = reqwest::Url::parse(&subscription.endpoint) else {
            return SendOutcome::Failed("malformed endpoint".into());
        };
        if url.scheme() != "https" {
            return SendOutcome::Failed("insecure endpoint".into());
        }
        let ua_public = decode_key(&subscription.keys.p256dh);
        let auth_secret = decode_key(&subscription.keys.auth);
        let (Some(ua_public), Some(auth_secret)) = (ua_public, auth_secret) else {
            return SendOutcome::Failed("malformed subscription keys".into());
        };
        let audience = url.origin().ascii_serialization();
        let authorization = match self.vapid_header(&audience) {
            Ok(header) => header,
            Err(error) => return SendOutcome::Failed(error),
        };
        let payload = json!({
            "title": "ToChat",
            "body": "New message",
            "type": "message",
            "from": from,
        })
        .to_string();
        let body = match self.encrypt(&ua_public, &auth_secret, payload.as_bytes()) {
            Ok(body) => body,
            Err(error) => return SendOutcome::Failed(error),
        };
        let response = client
            .post(url)
            .header("Authorization", authorization)
            .header("TTL", WEB_PUSH_TTL_SECONDS)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("Urgency", "high")
            .body(body)
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => SendOutcome::Delivered,
            Ok(response) if matches!(response.status().as_u16(), 404 | 410) => {
                SendOutcome::Unregistered
            }
            Ok(response) => {
                let status = response.status();
                let text = response.text().await.unwrap_or_default();
                SendOutcome::Failed(format!(
                    "{} {}",
                    status,
                    text.chars().take(200).collect::<String>()
                ))
            }
            Err(error) => SendOutcome::Failed(error.to_string()),
        }
    }
}

fn decode_key(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .ok()
}

pub struct PushService {
    client: reqwest::Client,
    fcm: Option<FcmAccount>,
    web_push: WebPush,
    last_push: Mutex<HashMap<i64, Instant>>,
}

impl PushService {
    pub fn new(fcm: Option<FcmAccount>, web_push: WebPush) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|error| format!("build push client: {error}"))?;
        Ok(Self {
            client,
            fcm,
            web_push,
            last_push: Mutex::new(HashMap::new()),
        })
    }

    pub fn web_push_public_key(&self) -> String {
        self.web_push.public_key()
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
        for (token, provider) in devices {
            let outcome = match provider.as_str() {
                "fcm" => match self.fcm.as_ref() {
                    Some(account) => self.send_fcm(account, &token, from, message_id).await,
                    None => continue,
                },
                "webpush" => self.web_push.send(&self.client, &token, from).await,
                _ => continue,
            };
            match outcome {
                SendOutcome::Delivered => {}
                SendOutcome::Unregistered => db.delete_push_device(&token).await,
                SendOutcome::Failed(error) => {
                    eprintln!(
                        "push send failed for {provider} {}: {}",
                        token.chars().take(80).collect::<String>(),
                        error
                    );
                }
            }
        }
    }

    async fn send_fcm(
        &self,
        account: &FcmAccount,
        token: &str,
        from: i64,
        message_id: &str,
    ) -> SendOutcome {
        let mut access_token = match account.access_token(false).await {
            Ok(token) => token,
            Err(error) => return SendOutcome::Failed(error),
        };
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
                        "priority": "high",
                        "notification": {
                            "channel_id": ANDROID_CHANNEL_ID,
                            "sound": "default",
                            "notification_priority": "PRIORITY_HIGH",
                            "visibility": "PUBLIC"
                        }
                    }
                }
            });
            let response = self
                .client
                .post(format!(
                    "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                    account.project_id
                ))
                .bearer_auth(&access_token)
                .json(&body)
                .send()
                .await;
            let Ok(response) = response else {
                return SendOutcome::Failed("network error".into());
            };
            let status = response.status();
            if status.is_success() {
                return SendOutcome::Delivered;
            }
            let text = response.text().await.unwrap_or_default();
            if status.as_u16() == 401 && !refreshed {
                refreshed = true;
                if let Ok(token) = account.access_token(true).await {
                    access_token = token;
                    continue;
                }
            }
            if matches!(status.as_u16(), 404 | 410) {
                return SendOutcome::Unregistered;
            }
            return SendOutcome::Failed(format!(
                "{} {}",
                status,
                text.chars().take(200).collect::<String>()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn web_push_keys_are_stable_across_starts() {
        let db = Database::open(":memory:").unwrap();
        let first = WebPush::load_or_create(&db).await.unwrap();
        let second = WebPush::load_or_create(&db).await.unwrap();
        assert_eq!(first.public_key(), second.public_key());
        assert_eq!(first.public_uncompressed.len(), 65);
        assert_eq!(first.public_uncompressed[0], 0x04);
    }

    #[tokio::test]
    async fn web_push_encrypts_a_decryptable_record() {
        let db = Database::open(":memory:").unwrap();
        let web_push = WebPush::load_or_create(&db).await.unwrap();
        let mut ua_secret_bytes = [7u8; 32];
        ua_secret_bytes[0] = 1;
        let ua_secret = SecretKey::from_slice(&ua_secret_bytes).unwrap();
        let ua_public = ua_secret.public_key().to_sec1_bytes();
        let auth = [9u8; 16];
        let body = web_push
            .encrypt(&ua_public, &auth, b"{\"title\":\"ToChat\"}")
            .unwrap();
        // Header: salt(16) || rs(4) || idlen(1) || as_public(65).
        assert_eq!(body[20], 65);
        assert_eq!(body.len(), 21 + 65 + 19 + 16);
        let as_public = &body[21..86];
        let salt = &body[..16];
        let ciphertext = &body[86..];
        let ua_key = PublicKey::from_sec1_bytes(as_public).unwrap();
        let shared = p256::ecdh::diffie_hellman(ua_secret.to_nonzero_scalar(), ua_key.as_affine());
        let mut key_info = Vec::new();
        key_info.extend_from_slice(b"WebPush: info\0");
        key_info.extend_from_slice(&ua_public);
        key_info.extend_from_slice(as_public);
        let mut ikm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&auth), &shared.raw_secret_bytes()[..])
            .expand(&key_info, &mut ikm)
            .unwrap();
        let hkdf = Hkdf::<Sha256>::new(Some(salt), &ikm);
        let mut cek = [0u8; 16];
        hkdf.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
            .unwrap();
        let mut nonce = [0u8; 12];
        hkdf.expand(b"Content-Encoding: nonce\0", &mut nonce)
            .unwrap();
        let cipher = Aes128Gcm::new_from_slice(&cek).unwrap();
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext)
            .unwrap();
        assert_eq!(plaintext, b"{\"title\":\"ToChat\"}\x02");
    }
}
