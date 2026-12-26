//! apus で組んだ Discord 風のチャット。ボイス・ビデオ・テキストを WebTransport で運ぶ。
//!
//! **apus 本体には含めない。** 本体は WebTransport を提供するライブラリに留める。
//! 相互運用を確かめる見本サーバ (`sample/server`) とも分けてある。あちらは
//! ライブラリの確認用、こちらは応用の見本。
//!
//! ```bash
//! docker compose -f sample/voicechat/compose.yml up --build
//! ```
//!
//! 設定は環境変数で渡す (既定はローカルで `cargo run` するときの値)。
//!
//! | 変数 | 既定 | 意味 |
//! |------|------|------|
//! | `VOICECHAT_BIND` | `127.0.0.1:4433` | 待ち受けるアドレス (UDP) |
//! | `VOICECHAT_AUTHORITY` | `127.0.0.1:4433` | ブラウザが繋ぐ先。`:authority` と照合する |
//! | `VOICECHAT_DB` | `voicechat.db` | SQLite のファイル |
//! | `VOICECHAT_CERTIFICATE` | `../web/certificate.json` | 証明書の指紋の書き先。ページが読む |
//!
//! 証明書は起動ごとに作り直し、`serverCertificateHashes` で渡す。条件 (ECDSA P-256、
//! 14 日以内) は `sample/server/src/main.rs` の説明と同じ。

mod hub;
mod protocol;
mod store;

use apus::{IncomingSession, WebTransportConnection, WebTransportServer};
use hub::Hub;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::error::Error;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use store::Store;
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;

const PATH: &str = "/voicechat";

/// 接続を許すオリジン。ポートを書かないのでどのポートとも一致する。
/// **照合しないと任意のページから繋がれる** (`sample/server` と同じ理由)。
const ALLOWED_ORIGINS: [&str; 2] = ["http://localhost", "http://127.0.0.1"];

const VALIDITY_DAYS: i64 = 13;

/// 同時に抱える接続数。ライブラリは数えないので応用が絞る。
const MAX_CONNECTIONS: usize = 64;

/// 抱えきれない接続を畳む符号 (`H3_EXCESSIVE_LOAD`、RFC 9114 §8.1)。
const H3_EXCESSIVE_LOAD: u32 = 0x0107;

struct Config {
    bind: SocketAddr,
    authority: String,
    database: PathBuf,
    certificate: PathBuf,
}

impl Config {
    fn read() -> Result<Self, Box<dyn Error>> {
        let read = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        Ok(Self {
            bind: read("VOICECHAT_BIND", "127.0.0.1:4433").parse()?,
            authority: read("VOICECHAT_AUTHORITY", "127.0.0.1:4433"),
            database: read("VOICECHAT_DB", "voicechat.db").into(),
            certificate: std::env::var_os("VOICECHAT_CERTIFICATE")
                .map_or_else(|| manifest_dir.join("../web/certificate.json"), PathBuf::from),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::read()?;
    let store = Store::open(&config.database).map_err(|error| error.to_string())?;
    let (certificate, private_key) = issue_credentials()?;
    let fingerprint = measure_fingerprint(&certificate);
    write_manifest(&config, &fingerprint)?;

    let server = WebTransportServer::bind(config.bind, vec![certificate], private_key)?;
    println!("listening    {} (https://{}{PATH})", config.bind, config.authority);
    println!("database     {}", config.database.display());
    println!("sha-256      {fingerprint}");

    let hub = Arc::new(Hub::new(store));
    let config = Arc::new(config);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(connection) = server.accept().await {
        let Ok(connection) = connection else { continue };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            connection.close(H3_EXCESSIVE_LOAD, b"too many connections");
            continue;
        };
        let (hub, config) = (Arc::clone(&hub), Arc::clone(&config));
        drop(tokio::spawn(async move {
            let _permit = permit;
            serve_connection(connection, hub, config).await;
        }));
    }
    Ok(())
}

/// ブラウザは 1 接続に 1 セッションだが、それ以外の相手のぶんも受け続ける。
async fn serve_connection(connection: WebTransportConnection, hub: Arc<Hub>, config: Arc<Config>) {
    while let Ok(incoming) = connection.accept_session().await {
        route_request(incoming, &hub, &config).await;
    }
}

async fn route_request(incoming: IncomingSession, hub: &Arc<Hub>, config: &Config) {
    let request = incoming.peek_request();
    let refusal = if request.path != PATH {
        Some(404)
    } else if request.authority != config.authority {
        Some(421)
    } else if !request.matches_origin(&ALLOWED_ORIGINS) {
        Some(403)
    } else {
        None
    };
    if let Some(status) = refusal {
        // 相手が決めた値は `{:?}` で出す。双方向の上書き文字で記録を偽装させない。
        println!("refused      {status} {:?} {:?}", request.path, request.origin);
        let _ = incoming.reject(status).await;
        return;
    }
    match incoming.accept().await {
        Ok(session) => drop(tokio::spawn(Arc::clone(hub).serve(Arc::new(session)))),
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

fn measure_fingerprint(certificate: &CertificateDer<'_>) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate.as_ref());
    digest.as_ref().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// ページが読む接続先と指紋。手で貼り付けずに済ませるためだけのもの。
fn write_manifest(config: &Config, fingerprint: &str) -> std::io::Result<()> {
    if let Some(parent) = config.certificate.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = format!(
        "{{\"url\":\"https://{}{PATH}\",\"fingerprint\":\"{fingerprint}\"}}\n",
        config.authority
    );
    std::fs::write(&config.certificate, body)
}
