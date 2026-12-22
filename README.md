# ToChat

Self-hosted chat-app with direct encrypted connections and a WebSocket relay.
The server handles accounts, contacts, and connection setup. Chat history is
kept on clients.

## Install a server

The installer supports Ubuntu 24.04 on a VPS with a public IPv4 address. No
arguments are required: it auto-detects the public IP, uses the fork's `main`
branch, and serves ToChat on **TCP 8443** so an existing xray listener can
keep TCP 443. A domain is not required.

```sh
curl -fsSL https://raw.githubusercontent.com/Sywice/tochat/main/scripts/install-vps.sh | ssh root@YOUR_SERVER 'bash'
```

Already inside an SSH session on the server? Run it locally there, with no
arguments:

```sh
# root
curl -fsSL https://raw.githubusercontent.com/Sywice/tochat/main/scripts/install-vps.sh | bash

# non-root
curl -fsSL https://raw.githubusercontent.com/Sywice/tochat/main/scripts/install-vps.sh | sudo bash
```

If auto-detection fails, pass the IP explicitly. Email is optional; without it
Certbot uses the no-email registration flow:

```sh
curl -fsSL https://raw.githubusercontent.com/Sywice/tochat/main/scripts/install-vps.sh | ssh root@YOUR_SERVER 'PUBLIC_IP=203.0.113.10 EMAIL=you@example.com bash'
```

The installer sets up ToChat, coturn, Nginx, an automatically renewed IP
certificate, and admin approval. It can be rerun; it preserves the database,
TURN secret, and admin token. Follow installation with
`ssh root@YOUR_SERVER 'journalctl -fu tochat-install'`.

Allow these ports in the provider firewall:

- TCP 80 for certificate validation.
- TCP 8443 for HTTPS/WSS and the admin page.
- UDP 3479 for STUN/TURN and UDP 49300–49331 for TURN relay.

The client Server URL is `https://YOUR_SERVER:8443`. Check services with
`systemctl is-active tochat nginx tochat-turn`; inspect logs with
`journalctl -fu tochat` or `journalctl -fu tochat-turn`.

## Approve registrations

New accounts are created only as registration requests. They cannot sign in
until an administrator approves them. Set an admin token in the server
environment:

```sh
CHAT_ADMIN_TOKEN=replace-with-a-long-random-token
```

The installer stores it in `/etc/tochat/admin.env`. Open
`https://YOUR_SERVER:8443/admin`, enter the token, and approve or reject pending
requests. The same token can be sent as the `X-ToChat-Admin` header to
`GET /admin/registrations`, `POST /admin/registrations/{id}/approve`,
`POST /admin/registrations/{id}/reject`, and
`POST /admin/registrations/reject-all`.

Without `CHAT_ADMIN_TOKEN`, approval endpoints are disabled and no new account
can become active. Pending requests expire after seven days and the queue is
capped, so an unauthenticated visitor cannot grow the database indefinitely.

## Configure clients

Download available packages from [GitHub Releases](https://github.com/nedoslop/tochat/releases). The current release workflow builds Windows x64 and Android clients plus Linux and Windows server binaries; it does not build a macOS app.

Enter the Server URL, username, and password. Add a contact and accept the
request on the other account. The client remembers the last successfully
used Server URL locally, but does not save the password.

To enable end-to-end encryption, set the same **Pre-shared key** or shared
password in both clients. Share the key securely. Without chat encryption,
the server can read messages relayed through it.

## iPhone / web client (PWA)

The server also hosts a small installable web client at
`https://YOUR_SERVER:8443/app`. It is text-only (no files, audio or calls) and
exists so iPhones can get push notifications without a paid Apple developer
account:

1. Open `https://YOUR_SERVER:8443/app` in Safari and choose **Share → Add to
   Home Screen**.
2. Open ToChat from the home-screen icon, sign in with the usual account and
   password.
3. In **Settings** (gear icon) enter the same **Pre-shared key** as your chat
   partner. Without the key messages are sent as plaintext and are neither
   queued offline nor pushed.
4. Tap the bell (or **Enable notifications** in Settings) and allow
   notifications. Web Push on iOS requires iOS 16.4+ and an app installed on
   the home screen.

How it works: browsers cannot set `Authorization` headers, so the web client
authenticates the WebSocket with subprotocol tokens (`tochat`,
`session.<token>` or `basic.<base64url(user:pass)>`, plus `offline`). The
server generates a VAPID key pair on first start and stores it in the database
(`app_settings`); push subscriptions are kept in `push_devices` with provider
`webpush` and receive the same generic “New message” alert as Android. No
extra configuration or certificates are needed beyond the existing installer
and nginx site.

## Delivery and storage

ToChat prefers LAN, then direct Internet, then TURN, then WebSocket relay.
The chat must be open on both clients while a connection is established. LAN
discovery uses UDP 39091. TURN uses UDP 3479 and 49300–49331.

The updated server queues encrypted text for offline recipients in its SQLite
database (`/var/lib/tochat/chat.db` on the standard VPS install). The recipient
client saves each message locally and acknowledges it; the server deletes it
after the acknowledgement. Items expire after 30 days. Limits are 1,000 items
and 16 MiB per sender and recipient, 64 KiB per item, and 256 MiB total. Files
and unencrypted messages are not queued. The server cannot validate the
message's encryption tag because it does not have the chat key.

File transfers stream in bounded blocks and require both clients to be online.
Large files are limited by available disk space. Quick-send limits are 8 MiB
for images and 16 MiB for audio. The recipient checks the file checksum.

## Android push notifications

Android clients can receive a notification when an encrypted text message is
queued for a device that has not acknowledged it within a few seconds. Push is
optional and the server stays fully functional without it.

1. Create a Firebase project for the Android package `com.nedoslop.tochat` and
   place its `google-services.json` in
   `client/src-tauri/gen/android/app/google-services.json` before building the
   APK. That file is intentionally not committed, so release builds read it
   from the `GOOGLE_SERVICES_JSON` repository secret. Without the file the app
   still builds and runs, just without push notifications.
2. Download a service-account JSON with the *Firebase Cloud Messaging API*
   role and copy it to the server as `/etc/tochat/fcm-service-account.json`
   (`chmod 600`). The installer passes it to the server as
   `--fcm-service-account` / `CHAT_FCM_SERVICE_ACCOUNT` when the file exists.
3. Rerun the installer or `systemctl restart tochat`. Tokens are registered per
   account over the existing WebSocket (`register_push`), and tokens rejected
   by FCM as unregistered are deleted automatically.

The server never includes message text in a notification; only a generic
"New message" alert with the sender id is sent.

The server database contains password hashes, profile data, contacts, blocks,
and pending encrypted queue entries; it does not keep chat history. Back up
the database before manual changes. The installer creates a verified backup
when updating an existing database to a different source revision. Rerun the
installer command to update an installer-managed VPS; update clients as well
for new protocol features.

## Build from source

From the repository root, build the server:

```sh
cargo build --locked --release --manifest-path server/Cargo.toml -j 1
```

Build a desktop client with the native toolchain, Rust, and Tauri CLI 2. Run
from `client/`:

```sh
cargo tauri build
```
