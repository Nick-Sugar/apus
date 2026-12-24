//! OBS の配信を WebTransport で受け、見ているブラウザ全員へ配る中継。
//!
//! **apus 本体には含めない。** 応用の見本で、全体は `sample/broadcast/README.md`。
//!
//! | 変数 | 既定 | 意味 |
//! |------|------|------|
//! | `BROADCAST_BIND` | `127.0.0.1:4434` | 待ち受けるアドレス (UDP) |
//! | `BROADCAST_AUTHORITY` | `127.0.0.1:4434` | 繋ぐ先。`:authority` と照合する |
//! | `BROADCAST_WATCH` | `../web/watch.json` | 視聴ページが読む接続先と指紋 |
//! | `BROADCAST_PUBLISH` | `../private/publish.json` | プラグインが読む接続先・証明書・**鍵** |
//!
//! 証明書と鍵は起動ごとに作り直す。プラグインは繋ぐたびに読み直すので追従する。

mod broadcasts;
mod relays;

use apus::{IncomingSession, WebTransportConnection, WebTransportServer};
use broadcasts::Broadcast;
use rcgen::{CertificateParams, KeyPair};
use ring::rand::SecureRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::error::Error;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;

const WATCH_PATH: &str = "/watch";
const PUBLISH_PATH: &str = "/publish";

/// 視聴を許すオリジン。ポートを書かないのでどのポートとも一致する。
const ALLOWED_ORIGINS: [&str; 2] = ["http://localhost", "http://127.0.0.1"];

/// `serverCertificateHashes` が許すのは 14 日以内。
const VALIDITY_DAYS: i64 = 13;

/// 同時に抱える接続数。ライブラリは数えないので応用が絞る。
const MAX_CONNECTIONS: usize = 256;

/// 抱えきれない接続を畳む符号 (`H3_EXCESSIVE_LOAD`、RFC 9114 §8.1)。
const H3_EXCESSIVE_LOAD: u32 = 0x0107;

struct Relay {
    authority: String,
    key: Arc<str>,
    broadcast: Arc<Broadcast>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let read = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let locate = |name: &str, default: &str| {
        std::env::var_os(name).map_or_else(|| sample.join(default), PathBuf::from)
    };
    let bind: SocketAddr = read("BROADCAST_BIND", "127.0.0.1:4434").parse()?;
    let authority = read("BROADCAST_AUTHORITY", "127.0.0.1:4434");

    let (certificate, private_key) = issue_credentials()?;
    let mut key = [0; 32];
    ring::rand::SystemRandom::new().fill(&mut key).map_err(|_| "no randomness")?;
    let key = encode_hex(&key);
    let fingerprint = encode_hex(ring::digest::digest(&ring::digest::SHA256, &certificate).as_ref());

    let server = WebTransportServer::bind(bind, vec![certificate.clone()], private_key)?;
    std::fs::write(
        locate("BROADCAST_WATCH", "web/watch.json"),
        serde_json::json!({
            "url": format!("https://{authority}{WATCH_PATH}"),
            "fingerprint": fingerprint,
        })
        .to_string(),
    )?;
    std::fs::write(
        locate("BROADCAST_PUBLISH", "private/publish.json"),
        serde_json::json!({
            "address": authority,
            "certificate": certificate.as_ref(),
            "key": key,
        })
        .to_string(),
    )?;
    println!("listening    {bind} (https://{authority})");

    let relay = Arc::new(Relay { authority, key: key.into(), broadcast: Arc::new(Broadcast::new()) });
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(connection) = server.accept().await {
        let Ok(connection) = connection else { continue };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            connection.close(H3_EXCESSIVE_LOAD, b"too many connections");
            continue;
        };
        let relay = Arc::clone(&relay);
        drop(tokio::spawn(async move {
            let _permit = permit;
            serve_connection(connection, &relay).await;
        }));
    }
    Ok(())
}

async fn serve_connection(connection: WebTransportConnection, relay: &Relay) {
    while let Ok(incoming) = connection.accept_session().await {
        route_request(incoming, relay).await;
    }
}

async fn route_request(incoming: IncomingSession, relay: &Relay) {
    let request = incoming.peek_request();
    let publishes = request.path == PUBLISH_PATH;
    let refusal = if !publishes && request.path != WATCH_PATH {
        Some(404)
    } else if request.authority != relay.authority {
        Some(421)
    } else if publishes && request.origin.is_some() {
        // 配信するのはプラグインだけ。ブラウザは必ず `origin` を載せてくる。
        Some(403)
    } else if !publishes && !request.matches_origin(&ALLOWED_ORIGINS) {
        Some(403)
    } else {
        None
    };
    if let Some(status) = refusal {
        println!("refused      {status} {:?} {:?}", request.path, request.origin);
        let _ = incoming.reject(status).await;
        return;
    }
    let broadcast = Arc::clone(&relay.broadcast);
    match incoming.accept().await {
        Ok(session) if publishes => {
            drop(tokio::spawn(relays::serve_publisher(session, broadcast, Arc::clone(&relay.key))));
        }
        Ok(session) => drop(tokio::spawn(relays::serve_viewer(session, broadcast))),
        Err(error) => eprintln!("accept failed: {error}"),
    }
}

fn issue_credentials() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Box<dyn Error>> {
    let key_pair = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(VALIDITY_DAYS);
    let certificate = params.self_signed(&key_pair)?;
    let private_key = PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    Ok((certificate.der().clone(), private_key))
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}
