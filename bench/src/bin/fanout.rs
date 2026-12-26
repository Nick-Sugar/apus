//! 大勢のクライアントから受け取り、毎秒 N 回、全員へデータグラムを配る負荷。
//!
//! サーバと負荷役を別プロセスにして、サーバだけの CPU を見る。まとめて回すのは
//! `scripts/fanout.sh`。
//!
//! ```text
//! fanout server  <証明書の書き先> <人数> <毎秒の回数> <1 回に 1 人へ送る通数> <1 通の長さ>
//! fanout clients <証明書の読み元> <人数> <毎秒の回数> <1 回に 1 人へ送る通数>
//! ```
//!
//! `FANOUT_PORTS=4` で待ち受けを 4 つのポートに分ける。quinn はソケットごとに受信役が
//! 1 つなので、1 つに集めると受信バッファが溢れて上りが落ちる。

use apus::infrastructure::transports::{build_server_tls_config, build_tls_config};
use apus::{Session, SessionConfig, WebTransportClient, WebTransportServer};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Barrier, Semaphore};
use tokio::task::JoinSet;

const FIRST_PORT: u16 = 4455;
/// 上り 1 通の長さ。位置と向き程度の入力を想定する。
const INPUT_LEN: usize = 32;
/// 配る仕事を分けるタスクの数。1 つで回すと 1 コアで頭打ちになる。
const SHARDS: usize = 8;
const WARM_UP: Duration = Duration::from_secs(3);
const WINDOW: Duration = Duration::from_secs(10);

fn read_clock_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_nanos() as u64
}

/// このプロセスが使った CPU 秒 (user + sys)。
fn read_cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("linux");
    let after_name = stat.rsplit_once(')').expect("has a name").1;
    let fields: Vec<&str> = after_name.split_whitespace().collect();
    // Linux の USER_HZ は 100。
    (fields[11].parse::<f64>().expect("utime") + fields[12].parse::<f64>().expect("stime")) / 100.0
}

fn read_ports() -> usize {
    std::env::var("FANOUT_PORTS").map_or(1, |ports| ports.parse().expect("a number"))
}

/// `index` 番目のクライアントが繋ぐ先。
fn pick_address(index: usize) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], FIRST_PORT + (index % read_ports()) as u16))
}

fn build_interval(hz: u64) -> tokio::time::Interval {
    tokio::time::interval(Duration::from_nanos(1_000_000_000 / hz))
}

async fn run_server(path: &str, clients: usize, hz: u64, per_tick: usize, len: usize) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into()]).expect("can generate");
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
    let tls = build_server_tls_config(vec![cert.der().clone()], key).expect("matches");
    let (accepted, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
    for index in 0..read_ports() {
        let server = WebTransportServer::bind_with_tls(pick_address(index), tls.clone()).expect("bind");
        let accepted = accepted.clone();
        tokio::spawn(async move {
            while let Some(connection) = server.accept().await {
                accepted.send(connection.expect("setup")).expect("server is running");
            }
        });
    }
    std::fs::write(path, cert.der()).expect("writable");

    let inputs = Arc::new(AtomicU64::new(0));
    let mut sessions = Vec::with_capacity(clients);
    let mut connections = Vec::with_capacity(clients);
    while sessions.len() < clients {
        let connection = arrivals.recv().await.expect("open");
        let session = Arc::new(connection.accept_session().await.expect("CONNECT").accept().await.expect("accept"));
        let (reader, inputs) = (session.clone(), inputs.clone());
        tokio::spawn(async move {
            while reader.read_datagram().await.is_ok() {
                inputs.fetch_add(1, Ordering::Relaxed);
            }
        });
        sessions.push(session);
        connections.push(connection);
    }

    let ticks = Arc::new(AtomicU64::new(0));
    let slowest_ns = Arc::new(AtomicU64::new(0));
    for shard in sessions.chunks(clients.div_ceil(SHARDS)) {
        let shard: Vec<Arc<Session>> = shard.to_vec();
        let (ticks, slowest_ns) = (ticks.clone(), slowest_ns.clone());
        tokio::spawn(async move {
            let mut interval = build_interval(hz);
            let mut payload = vec![7u8; len];
            loop {
                interval.tick().await;
                let started = Instant::now();
                payload[..8].copy_from_slice(&read_clock_ns().to_be_bytes());
                for session in &shard {
                    for _ in 0..per_tick {
                        let _ = session.send_datagram(&payload);
                    }
                }
                ticks.fetch_add(1, Ordering::Relaxed);
                slowest_ns.fetch_max(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }
        });
    }
    let shards = sessions.chunks(clients.div_ceil(SHARDS)).len() as f64;

    tokio::time::sleep(WARM_UP).await;
    let (cpu, started) = (read_cpu_seconds(), Instant::now());
    ticks.store(0, Ordering::Relaxed);
    inputs.store(0, Ordering::Relaxed);
    slowest_ns.store(0, Ordering::Relaxed);
    tokio::time::sleep(WINDOW).await;
    let seconds = started.elapsed().as_secs_f64();
    println!(
        "  server : {:.1} cores | {:.1} ticks/s | inputs {:.1}% | slowest tick {:.1} ms",
        (read_cpu_seconds() - cpu) / seconds,
        ticks.load(Ordering::Relaxed) as f64 / shards / seconds,
        inputs.load(Ordering::Relaxed) as f64 / seconds / (clients as u64 * hz) as f64 * 100.0,
        slowest_ns.load(Ordering::Relaxed) as f64 / 1e6,
    );
    // 負荷役が測り終えるまで配り続ける。
    sessions[0].wait_closed().await.ok();
}

async fn run_clients(path: &str, clients: usize, hz: u64, per_tick: usize) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(std::fs::read(path).expect("server is up"))).expect("valid");
    let tls = build_tls_config(roots).expect("ring");
    let permits = Arc::new(Semaphore::new(32));
    let ready = Arc::new(Barrier::new(clients + 1));
    let measuring = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let mut tasks = JoinSet::new();
    for index in 0..clients {
        let (tls, permits, ready) = (tls.clone(), permits.clone(), ready.clone());
        let (measuring, stop) = (measuring.clone(), stop.clone());
        tasks.spawn(async move {
            // 本番と同じく 1 人 1 ソケット。
            let client = WebTransportClient::with_tls(tls).expect("bind");
            let permit = permits.acquire().await.expect("open");
            let address = pick_address(index);
            let authority = format!("localhost:{}", address.port());
            let session = client
                .connect(address, &SessionConfig::new(&authority, "/fanout"))
                .await
                .expect("session");
            drop(permit);
            ready.wait().await;
            // 全員が同じ瞬間に送らないようにずらす。
            tokio::time::sleep(Duration::from_nanos(1_000_000_000 / hz * index as u64 / clients as u64)).await;
            let mut interval = build_interval(hz);
            let mut latencies_us: Vec<u32> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = interval.tick() => { let _ = session.send_datagram(&[1u8; INPUT_LEN]); }
                    datagram = session.read_datagram() => {
                        let Ok(datagram) = datagram else { break };
                        if measuring.load(Ordering::Relaxed) {
                            let sent = u64::from_be_bytes(datagram[..8].try_into().expect("stamped"));
                            latencies_us.push((read_clock_ns().saturating_sub(sent) / 1000) as u32);
                        }
                    }
                }
            }
            latencies_us
        });
    }
    ready.wait().await;
    println!("  connect: {clients} sessions in {:.1} s", started.elapsed().as_secs_f64());
    tokio::time::sleep(WARM_UP).await;
    let (cpu, started) = (read_cpu_seconds(), Instant::now());
    measuring.store(true, Ordering::Relaxed);
    tokio::time::sleep(WINDOW).await;
    measuring.store(false, Ordering::Relaxed);
    let seconds = started.elapsed().as_secs_f64();
    let cores = (read_cpu_seconds() - cpu) / seconds;
    stop.store(true, Ordering::Relaxed);

    let expected_each = hz as f64 * per_tick as f64 * seconds;
    let (mut all, mut worst) = (Vec::new(), f64::MAX);
    while let Some(latencies) = tasks.join_next().await {
        let latencies = latencies.expect("client");
        worst = worst.min(latencies.len() as f64 / expected_each * 100.0);
        all.extend(latencies);
    }
    all.sort_unstable();
    let pick = |q: f64| all.get((all.len() as f64 * q) as usize).map_or(f64::NAN, |us| f64::from(*us) / 1000.0);
    println!(
        "  clients: delivered {:.1}% (worst client {worst:.1}%) | latency ms p50 {:.1} p99 {:.1} p99.9 {:.1} | {cores:.1} cores",
        all.len() as f64 / (expected_each * clients as f64) * 100.0,
        pick(0.5), pick(0.99), pick(0.999),
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let number = |index: usize| args[index].parse::<usize>().expect("a number");
    match args[1].as_str() {
        "server" => run_server(&args[2], number(3), number(4) as u64, number(5), number(6)).await,
        "clients" => run_clients(&args[2], number(3), number(4) as u64, number(5)).await,
        other => panic!("server or clients, not {other}"),
    }
}
