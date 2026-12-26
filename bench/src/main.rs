//! 同じ負荷を apus と素の quinn にかけて、かかった時間を並べる。
//!
//! 素の quinn も apus の TLS と transport の設定で組むので、差は apus が足した層
//! (HTTP/3、ストリーム見出し、セッションのフロー制御、振り分け) の重さになる。
//!
//! ```text
//! cargo run --release -- [回数]
//! ```
//!
//! `BENCH_SIDE=apus` (または `quinn`) で片方だけ、`BENCH_WORKLOAD=small` (`bulk`・`datagram`)
//! で 1 つの負荷だけ回す。perf でその側だけを取るときに使う。

use apus::infrastructure::transports::{
    build_server_tls_config, build_tls_config, build_transport_config,
};
use apus::{Session, SessionConfig, WebTransportClient, WebTransportConnection, WebTransportServer};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const BULK_LEN: usize = 256 << 20;
const CHUNK_LEN: usize = 64 << 10;
const SMALL_STREAMS: usize = 20_000;
const SMALL_LEN: usize = 1024;
const SMALL_CONCURRENCY: usize = 64;
const DATAGRAMS: usize = 200_000;
const DATAGRAM_LEN: usize = 1000;
/// 最後のデータグラムからこれだけ何も来なければ、届くものは届いたとみなす。
const DATAGRAM_QUIET: Duration = Duration::from_millis(300);

struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn generate_identity() -> Identity {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).expect("can generate");
    Identity {
        certificate: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    }
}

fn build_client_tls(identity: &Identity) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.certificate.clone()).expect("valid");
    build_tls_config(roots).expect("ring")
}

fn build_server_tls(identity: &Identity) -> rustls::ServerConfig {
    build_server_tls_config(vec![identity.certificate.clone()], identity.key.clone_key())
        .expect("matches")
}

fn build_payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// 1 回分の結果。
#[derive(Default, Clone, Copy)]
struct Timings {
    bulk: Duration,
    small: Duration,
    datagram_send: Duration,
    datagrams_received: u64,
}

// ---------------------------------------------------------------- apus

struct ApusPair {
    _server: WebTransportServer,
    _connection: WebTransportConnection,
    _client: WebTransportClient,
    client: Arc<Session>,
    received: Arc<AtomicU64>,
    bulk_done: Arc<tokio::sync::Notify>,
}

async fn start_apus(identity: &Identity) -> ApusPair {
    let server =
        WebTransportServer::bind_with_tls("127.0.0.1:0".parse().expect("literal"), build_server_tls(identity))
            .expect("bind");
    let address = server.read_local_address().expect("bound");
    let client = WebTransportClient::with_tls(build_client_tls(identity)).expect("bind");
    let authority = format!("localhost:{}", address.port());
    let config = SessionConfig::new(&authority, "/bench");
    let (session, accepted) = tokio::join!(client.connect(address, &config), async {
        let connection = server.accept().await.expect("open").expect("setup");
        let incoming = connection.accept_session().await.expect("CONNECT");
        let session = incoming.accept().await.expect("accept");
        (connection, session)
    });
    let (connection, server_session) = accepted;
    let received = Arc::new(AtomicU64::new(0));
    let bulk_done = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(serve_apus(Arc::new(server_session), received.clone(), bulk_done.clone()));
    ApusPair {
        _server: server,
        _connection: connection,
        _client: client,
        client: Arc::new(session.expect("session")),
        received,
        bulk_done,
    }
}

async fn serve_apus(session: Arc<Session>, received: Arc<AtomicU64>, bulk_done: Arc<tokio::sync::Notify>) {
    loop {
        tokio::select! {
            uni = session.accept_uni() => {
                let Ok(mut stream) = uni else { return };
                let bulk_done = bulk_done.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; CHUNK_LEN];
                    while let Ok(Some(_)) = stream.read(&mut buffer).await {}
                    bulk_done.notify_one();
                });
            }
            bi = session.accept_bi() => {
                let Ok((mut send, mut receive)) = bi else { return };
                tokio::spawn(async move {
                    let data = receive.read_to_end(SMALL_LEN * 2).await.expect("read");
                    send.write_all(&data).await.expect("write");
                    send.finish().expect("finish");
                });
            }
            datagram = session.read_datagram() => {
                if datagram.is_err() { return }
                received.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn run_apus(pair: &ApusPair) -> Timings {
    let mut bulk = Duration::ZERO;
    if wants("bulk") {
    let chunk = build_payload(CHUNK_LEN);
    let started = Instant::now();
    let mut stream = pair.client.open_uni().await.expect("open");
    for _ in 0..BULK_LEN / CHUNK_LEN {
        stream.write_all(&chunk).await.expect("write");
    }
    stream.finish().expect("finish");
    pair.bulk_done.notified().await;
    bulk = started.elapsed();
    }

    let mut small_elapsed = Duration::ZERO;
    if wants("small") {
    let small = build_payload(SMALL_LEN);
    let permits = Arc::new(Semaphore::new(SMALL_CONCURRENCY));
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..SMALL_STREAMS {
        let permit = permits.clone().acquire_owned().await.expect("open");
        let session = pair.client.clone();
        let small = small.clone();
        tasks.spawn(async move {
            let (mut send, mut receive) = session.open_bi().await.expect("open");
            send.write_all(&small).await.expect("write");
            send.finish().expect("finish");
            let echoed = receive.read_to_end(SMALL_LEN * 2).await.expect("read");
            assert_eq!(echoed.len(), SMALL_LEN);
            drop(permit);
        });
    }
    while tasks.join_next().await.is_some() {}
    small_elapsed = started.elapsed();
    }

    let (mut datagram_send, mut datagrams_received) = (Duration::ZERO, 0);
    if wants("datagram") {
    let datagram = build_payload(DATAGRAM_LEN);
    pair.received.store(0, Ordering::Relaxed);
    let started = Instant::now();
    for i in 0..DATAGRAMS {
        let _ = pair.client.send_datagram(&datagram);
        if i % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }
    datagram_send = started.elapsed();
    datagrams_received = wait_quiet(&pair.received).await;
    }

    Timings { bulk, small: small_elapsed, datagram_send, datagrams_received }
}

// ---------------------------------------------------------------- quinn

struct QuinnPair {
    _server: quinn::Endpoint,
    _client: quinn::Endpoint,
    connection: quinn::Connection,
    received: Arc<AtomicU64>,
    bulk_done: Arc<tokio::sync::Notify>,
}

async fn start_quinn(identity: &Identity) -> QuinnPair {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(build_server_tls(identity)).expect("tls13");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(build_transport_config()));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().expect("literal")).expect("bind");
    let address: SocketAddr = server.local_addr().expect("bound");

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(build_client_tls(identity)).expect("tls13");
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(build_transport_config()));
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().expect("literal")).expect("bind");
    client.set_default_client_config(client_config);

    let (connection, server_connection) = tokio::join!(
        async { client.connect(address, "localhost").expect("config").await.expect("handshake") },
        async { server.accept().await.expect("open").await.expect("handshake") }
    );
    let received = Arc::new(AtomicU64::new(0));
    let bulk_done = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(serve_quinn(server_connection, received.clone(), bulk_done.clone()));
    QuinnPair { _server: server, _client: client, connection, received, bulk_done }
}

async fn serve_quinn(connection: quinn::Connection, received: Arc<AtomicU64>, bulk_done: Arc<tokio::sync::Notify>) {
    loop {
        tokio::select! {
            uni = connection.accept_uni() => {
                let Ok(mut stream) = uni else { return };
                let bulk_done = bulk_done.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; CHUNK_LEN];
                    while let Ok(Some(_)) = stream.read(&mut buffer).await {}
                    bulk_done.notify_one();
                });
            }
            bi = connection.accept_bi() => {
                let Ok((mut send, mut receive)) = bi else { return };
                tokio::spawn(async move {
                    let data = receive.read_to_end(SMALL_LEN * 2).await.expect("read");
                    send.write_all(&data).await.expect("write");
                    send.finish().expect("finish");
                });
            }
            datagram = connection.read_datagram() => {
                if datagram.is_err() { return }
                received.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn run_quinn(pair: &QuinnPair) -> Timings {
    let mut bulk = Duration::ZERO;
    if wants("bulk") {
    let chunk = build_payload(CHUNK_LEN);
    let started = Instant::now();
    let mut stream = pair.connection.open_uni().await.expect("open");
    for _ in 0..BULK_LEN / CHUNK_LEN {
        stream.write_all(&chunk).await.expect("write");
    }
    stream.finish().expect("finish");
    pair.bulk_done.notified().await;
    bulk = started.elapsed();
    }

    let mut small_elapsed = Duration::ZERO;
    if wants("small") {
    let small = build_payload(SMALL_LEN);
    let permits = Arc::new(Semaphore::new(SMALL_CONCURRENCY));
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..SMALL_STREAMS {
        let permit = permits.clone().acquire_owned().await.expect("open");
        let connection = pair.connection.clone();
        let small = small.clone();
        tasks.spawn(async move {
            let (mut send, mut receive) = connection.open_bi().await.expect("open");
            send.write_all(&small).await.expect("write");
            send.finish().expect("finish");
            let echoed = receive.read_to_end(SMALL_LEN * 2).await.expect("read");
            assert_eq!(echoed.len(), SMALL_LEN);
            drop(permit);
        });
    }
    while tasks.join_next().await.is_some() {}
    small_elapsed = started.elapsed();
    }

    let (mut datagram_send, mut datagrams_received) = (Duration::ZERO, 0);
    if wants("datagram") {
    let datagram = build_payload(DATAGRAM_LEN);
    pair.received.store(0, Ordering::Relaxed);
    let started = Instant::now();
    for i in 0..DATAGRAMS {
        // apus と同じく、応用が持つ `&[u8]` から 1 通ずつ作る。
        let _ = pair.connection.send_datagram(bytes::Bytes::copy_from_slice(&datagram));
        if i % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }
    datagram_send = started.elapsed();
    datagrams_received = wait_quiet(&pair.received).await;
    }

    Timings { bulk, small: small_elapsed, datagram_send, datagrams_received }
}

// ---------------------------------------------------------------- 共通

/// `BENCH_WORKLOAD` (`bulk`・`small`・`datagram` のどれか) が付いていればそれだけ回す。
fn wants(workload: &str) -> bool {
    std::env::var("BENCH_WORKLOAD").map_or(true, |only| only == workload)
}

async fn wait_quiet(counter: &AtomicU64) -> u64 {
    let mut last = counter.load(Ordering::Relaxed);
    loop {
        tokio::time::sleep(DATAGRAM_QUIET).await;
        let now = counter.load(Ordering::Relaxed);
        if now == last {
            return now;
        }
        last = now;
    }
}

fn print_row(name: &str, timings: &Timings) {
    let bulk_mib = (BULK_LEN >> 20) as f64 / timings.bulk.as_secs_f64();
    let small_rate = SMALL_STREAMS as f64 / timings.small.as_secs_f64();
    let datagram_rate = DATAGRAMS as f64 / timings.datagram_send.as_secs_f64();
    println!(
        "{name:<6} bulk {bulk_mib:>8.1} MiB/s | small {small_rate:>8.0} streams/s | datagram send {datagram_rate:>9.0} /s, delivered {:>6}/{DATAGRAMS}",
        timings.datagrams_received
    );
}

#[tokio::main]
async fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(3);
    let side = std::env::var("BENCH_SIDE").unwrap_or_default();
    let identity = generate_identity();
    for round in 1..=rounds {
        println!("-- round {round}");
        if side != "apus" {
            let quinn_pair = start_quinn(&identity).await;
            print_row("quinn", &run_quinn(&quinn_pair).await);
        }
        if side != "quinn" {
            let apus_pair = start_apus(&identity).await;
            print_row("apus", &run_apus(&apus_pair).await);
        }
    }
}
