//! Node access without a VPN tunnel: iroh (QUIC in userspace), addressed by
//! public key (rule D9). A toy shard store: PUT and GET by BLAKE3 hash.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr,
    endpoint::{Connection, presets},
};

const ALPN: &[u8] = b"graviton-spike/0";
const MAX: usize = 16 << 20;
type Shards = Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>;

async fn endpoint(serve: bool) -> Result<Endpoint> {
    let mut b = Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled);
    if serve {
        b = b.alpns(vec![ALPN.to_vec()]);
    }
    Ok(b.bind().await?)
}

/// Starts a node; returns its endpoint. Runs until the endpoint is closed.
pub async fn serve() -> Result<Endpoint> {
    let ep = endpoint(true).await?;
    let accept = ep.clone();
    tokio::spawn(async move {
        let shards = Shards::default();
        while let Some(incoming) = accept.accept().await {
            let shards = shards.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        tokio::spawn(handle(shards.clone(), send, recv));
                    }
                }
            });
        }
    });
    Ok(ep)
}

async fn handle(shards: Shards, mut send: iroh::endpoint::SendStream, mut recv: iroh::endpoint::RecvStream) -> Result<()> {
    let req = recv.read_to_end(MAX + 1).await?;
    let (op, body) = req.split_first().context("empty request")?;
    let reply = match op {
        b'P' => {
            let id = *blake3::hash(body).as_bytes();
            shards.lock().unwrap().insert(id, body.to_vec());
            id.to_vec()
        }
        _ => shards.lock().unwrap().get(body).cloned().unwrap_or_default(),
    };
    send.write_all(&reply).await?;
    send.finish()?;
    Ok(())
}

async fn call(conn: &Connection, op: u8, body: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[op]).await?;
    send.write_all(body).await?;
    send.finish()?;
    Ok(recv.read_to_end(MAX).await?)
}

/// Uploads and re-reads `count` shards of 1 MiB. `addr` is only a hint where
/// to find the node; the connection fails if the key does not match `node`.
pub async fn exercise(node: EndpointId, addr: SocketAddr, count: usize) -> Result<String> {
    let ep = endpoint(false).await?;
    let target = EndpointAddr::from_parts(node, [TransportAddr::Ip(addr)]);
    let start = std::time::Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(60), ep.connect(target, ALPN)).await??;
    let connected = start.elapsed();
    ensure!(conn.remote_id() == node, "wrong node key");
    let start = std::time::Instant::now();
    for i in 0..count {
        let shard = super::pseudo_random(900 + i as u64, 1 << 20);
        let id = call(&conn, b'P', &shard).await?;
        ensure!(id == blake3::hash(&shard).as_bytes(), "node stored something else");
        ensure!(call(&conn, b'G', &id).await? == shard, "shard differs after read");
    }
    let secs = start.elapsed().as_secs_f64();
    conn.close(0u32.into(), b"done");
    ep.close().await;
    Ok(format!("connected to {} in {connected:.0?}, {count} MiB up and down in {secs:.2} s", node.fmt_short()))
}

pub async fn loopback() -> Result<String> {
    let server = serve().await?;
    let port = server.bound_sockets().iter().find(|a| a.is_ipv4()).context("no socket")?.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let ok = exercise(server.id(), addr, 8).await?;
    // Same address, other key: must be refused.
    let other = iroh::SecretKey::generate().public();
    ensure!(exercise(other, addr, 1).await.is_err(), "accepted a wrong node key");
    server.close().await;
    Ok(format!("{ok}; wrong key refused"))
}
