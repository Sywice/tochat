mod admin;
mod auth;
mod db;
mod protocol;
mod push;
mod pwa;
mod state;
mod turn;
mod util;
mod ws;

use std::{net::SocketAddrV4, sync::Arc};

use axum::{
    routing::{get, post},
    Router,
};
use clap::Parser;
use dashmap::DashMap;
use mimalloc::MiMalloc;

use db::Database;
use state::AppState;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

/// Command-line configuration.
///
/// Precedence: CLI flag > environment variable > default.
/// `CHAT_PORT` and `CHAT_DB` are the pre-existing env vars and still work;
/// `CHAT_HOST` is new (the bind host used to be hardcoded to 0.0.0.0).
#[derive(Debug, Parser)]
#[command(name = "chat-server", version, about = "WebSocket chat relay server")]
struct Args {
    /// Address to bind: an IP (e.g. 127.0.0.1, ::1) or hostname (e.g. localhost).
    #[arg(long, env = "CHAT_HOST", default_value = "0.0.0.0")]
    host: String,

    /// TCP port to listen on (0 = let the OS pick a free port).
    #[arg(short, long, env = "CHAT_PORT", default_value_t = 8080)]
    port: u16,

    /// Path to the SQLite database file.
    #[arg(long, env = "CHAT_DB", default_value = "chat.db")]
    db: String,

    /// IPv4 address and UDP port of a STUN service reachable by clients.
    #[arg(long, env = "CHAT_STUN_SERVER")]
    stun_server: Option<SocketAddrV4>,

    /// TURN listener whose IPv4 address is also used for the relay allocations.
    #[arg(long, env = "CHAT_TURN_SERVER")]
    turn_server: Option<SocketAddrV4>,

    #[arg(long, env = "CHAT_TURN_RELAY_MIN", default_value_t = 49300)]
    turn_relay_min: u16,

    #[arg(long, env = "CHAT_TURN_RELAY_MAX", default_value_t = 49331)]
    turn_relay_max: u16,

    /// Path to the coturn shared secret. Requires a loopback listener behind a TLS proxy.
    #[arg(long, env = "CHAT_TURN_SECRET_FILE", requires = "turn_server")]
    turn_secret_file: Option<std::path::PathBuf>,

    /// Token required by /admin registration approval endpoints.
    #[arg(long, env = "CHAT_ADMIN_TOKEN", hide_env_values = true)]
    admin_token: Option<String>,

    /// Firebase service-account JSON used for Android FCM push.
    #[arg(long, env = "CHAT_FCM_SERVICE_ACCOUNT")]
    fcm_service_account: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.stun_server.is_some_and(|server| server.port() == 0) {
        panic!("the STUN server must have a non-zero UDP port");
    }

    let turn_endpoint = args.turn_server.map(|server| {
        assert!(
            server.port() != 0
                && !server.ip().is_unspecified()
                && !server.ip().is_multicast()
                && !server.ip().is_broadcast()
                && args.turn_relay_min != 0
                && args.turn_relay_min <= args.turn_relay_max,
            "invalid TURN address or relay port range",
        );
        protocol::TurnEndpoint {
            server,
            relay_min: args.turn_relay_min,
            relay_max: args.turn_relay_max,
        }
    });
    let turn_issuer = args.turn_secret_file.map(|path| {
        assert!(
            args.host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
            "TURN credential issuance requires a loopback bind address behind a TLS proxy",
        );
        Arc::new(turn::TurnIssuer::from_file(&path).expect("failed to read the TURN shared secret"))
    });
    let db = Database::open(&args.db).expect("failed to open database");
    let fcm = args
        .fcm_service_account
        .and_then(|path| match push::FcmAccount::from_file(&path) {
            Ok(account) => {
                eprintln!("FCM push enabled for project {}", account.project_id());
                Some(account)
            }
            Err(error) => {
                eprintln!("FCM disabled: {error}");
                None
            }
        });
    let web_push = push::WebPush::load_or_create(&db)
        .await
        .expect("failed to load the web push VAPID key");
    let push =
        Arc::new(push::PushService::new(fcm, web_push).expect("failed to build the push service"));
    let state = AppState {
        db,
        online: Arc::new(DashMap::new()),
        user_status: Arc::new(DashMap::new()),
        pulls: Arc::new(DashMap::new()),
        stun_server: args.stun_server,
        turn_endpoint,
        turn_issuer,
        admin_token: args.admin_token.map(Arc::from),
        push: Some(push),
    };

    let app = Router::new()
        .route("/register", post(auth::register))
        .route("/login", get(ws::ws_handler))
        .route("/app", get(pwa::redirect))
        .route("/app/", get(pwa::index))
        .route("/app/vapid", get(pwa::vapid))
        .route("/app/{*path}", get(pwa::asset))
        .route("/admin", get(admin::page))
        .route("/admin/registrations", get(admin::list))
        .route("/admin/registrations/reject-all", post(admin::reject_all))
        .route("/admin/registrations/{id}/approve", post(admin::approve))
        .route("/admin/registrations/{id}/reject", post(admin::reject))
        .with_state(state);

    // If the host is a literal IP, build a SocketAddr so IPv6 hosts get
    // bracketed correctly ("[::1]:8080"). Hostnames go through DNS as before.
    let addr = match args.host.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, args.port).to_string(),
        Err(_) => format!("{}:{}", args.host, args.port),
    };

    let mut listener = None;
    for _ in 0..50 {
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
    let listener = listener.unwrap_or_else(|| panic!("failed to bind tcp listener on {addr}"));

    // Print the actually-bound address so `--port 0` shows the real port.
    let local = listener.local_addr().expect("failed to read local address");
    println!("server listening on {local}");

    axum::serve(listener, app).await.unwrap();
}
