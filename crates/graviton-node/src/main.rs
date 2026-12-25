use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use graviton_node::{Node, NodeConfig};
use graviton_proto::{PublicKey, ids::PairingString};

/// Graviton storage node
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Directory for the node key, the index and all shards
    #[arg(long, env = "GRAVITON_NODE_DATA", default_value = "graviton-node-data")]
    data: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the node
    Run(Run),
    /// Print the pairing string that others need to use this node
    Pair {
        /// Address under which others reach this node, as host:port
        address: String,
    },
    /// Allow a device to store libraries here
    Allow {
        /// Device id, as printed by `graviton device`
        device: PublicKey,
        /// Note for yourself, e.g. the name of the owner
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Take a device off the allow-list
    Deny { device: PublicKey },
    /// List allowed devices
    Peers,
}

#[derive(Args)]
struct Run {
    /// Address to listen on. Use the address of a private network (WireGuard),
    /// the traffic is signed but not encrypted.
    #[arg(long, env = "GRAVITON_NODE_LISTEN", default_value = "127.0.0.1:7420")]
    listen: String,

    /// Space for all libraries together, in GiB
    #[arg(long, env = "GRAVITON_NODE_CAPACITY_GIB", default_value_t = 100)]
    capacity_gib: u64,

    /// Space per library, in GiB
    #[arg(long, env = "GRAVITON_NODE_QUOTA_GIB", default_value_t = 100)]
    quota_gib: u64,

    /// Hours between a removal request and the removal
    #[arg(long, env = "GRAVITON_NODE_GRACE_HOURS", default_value_t = 168)]
    grace_hours: u64,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let mut config = NodeConfig::new(&cli.data);
    match cli.command {
        Command::Run(run) => {
            config.capacity = run.capacity_gib.saturating_mul(1 << 30);
            config.quota_per_library = run.quota_gib.saturating_mul(1 << 30);
            config.grace = std::time::Duration::from_secs(run.grace_hours.saturating_mul(3600));
            serve(Node::open(config)?, &run.listen)
        }
        Command::Pair { address } => {
            let node_id = Node::open(config)?.id();
            println!("{}", PairingString { node_id, address });
            Ok(())
        }
        Command::Allow { device, label } => Node::open(config)?.allow(&device, &label),
        Command::Deny { device } => {
            anyhow::ensure!(Node::open(config)?.deny(&device)?, "the device is not on the list");
            Ok(())
        }
        Command::Peers => {
            for peer in Node::open(config)?.peers()? {
                println!("{}  {}", peer.key, peer.label);
            }
            Ok(())
        }
    }
}

#[tokio::main]
async fn serve(node: Node, listen: &str) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    log::info!("node {} listens on {}", node.id().to_node_string(), listener.local_addr()?);
    node.serve(listener, shutdown()).await?;
    Ok(())
}

/// Ctrl-C, or SIGTERM as sent by container runtimes.
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
