use std::{
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use graviton_core::{
    Client, ClientConfig, Library, LibraryId, NodeEntry, PairingString, Protection, SecurityLevel,
    Snapshot, Tier,
    engine::{BackupOptions, EntryKind},
    progress::{Phase, Progress, ProgressUpdate},
    secrets::FileSecretStore,
    source::BackupSource,
};

/// Graviton: encrypted backup, spread over storage nodes
///
/// Prototype. Keys are stored as plain files in the home directory. Do not use
/// it for data that exists nowhere else.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Directory for keys, state and cache [default: per-user data directory]
    #[arg(long, env = "GRAVITON_HOME", global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the id of this device, which node owners have to allow
    Device,
    /// Manage storage nodes
    #[command(subcommand)]
    Node(NodeCommand),
    /// Manage libraries
    #[command(subcommand)]
    Library(LibraryCommand),
    /// Back up files and folders
    Backup {
        #[command(flatten)]
        library: LibraryArg,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Glob pattern of files to leave out
        #[arg(long)]
        exclude: Vec<String>,
        /// Name shown with the snapshot [default: name of this computer]
        #[arg(long)]
        host: Option<String>,
    },
    /// List snapshots, newest first
    Snapshots {
        #[command(flatten)]
        library: LibraryArg,
    },
    /// List a folder of a snapshot
    Ls {
        #[command(flatten)]
        library: LibraryArg,
        /// Start of a snapshot id, or `latest`
        snapshot: String,
        #[arg(default_value = "")]
        path: String,
    },
    /// Restore files and folders
    Restore {
        #[command(flatten)]
        library: LibraryArg,
        /// Start of a snapshot id, or `latest`
        snapshot: String,
        /// Folder to restore into
        target: PathBuf,
        /// Restore only this file or folder of the snapshot (repeatable)
        #[arg(long)]
        path: Vec<String>,
    },
    /// Show whether the data is safe
    Status {
        #[command(flatten)]
        library: LibraryArg,
    },
    /// Let every node prove that it still has its data
    Check {
        #[command(flatten)]
        library: LibraryArg,
        /// Also read and verify all content
        #[arg(long)]
        read_data: bool,
    },
    /// Remove snapshots and the data only they need
    Forget {
        #[command(flatten)]
        library: LibraryArg,
        #[arg(required = true)]
        snapshots: Vec<String>,
    },
    /// Write the library as a plain restic repository
    Export {
        #[command(flatten)]
        library: LibraryArg,
        target: PathBuf,
        /// Print the password for the exported repository
        #[arg(long)]
        show_password: bool,
    },
}

#[derive(clap::Args)]
struct LibraryArg {
    /// Name or id of the library. Not needed if there is only one.
    #[arg(long, short, env = "GRAVITON_LIBRARY")]
    library: Option<String>,
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Add a node
    Add {
        name: String,
        /// Pairing string, as printed by `graviton-node pair`
        pairing: PairingString,
    },
    /// Contact all nodes and list them
    List,
    /// Remove a node that holds no data
    Remove { name: String },
}

#[derive(Subcommand)]
enum LibraryCommand {
    /// Create an empty library on the known nodes
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = Level::Standard)]
        level: Level,
    },
    List,
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    /// A backup completes with one node down
    Standard,
    /// A backup needs all nodes
    Strict,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("error")).init();
    let cli = Cli::parse();
    let home = match cli.home {
        Some(h) => h,
        None => dirs::data_local_dir().context("no home directory, use --home")?.join("graviton"),
    };
    let secrets = Arc::new(FileSecretStore::new(home.join("keys"))?);
    let config = ClientConfig::new(home.join("state"), home.join("cache"), secrets);
    let client = Client::open(config)?;

    match cli.command {
        Command::Device => println!("{}", client.device_id()),
        Command::Node(c) => node(&client, c)?,
        Command::Library(LibraryCommand::Create { name, level }) => {
            let level = match level {
                Level::Standard => SecurityLevel::Standard,
                Level::Strict => SecurityLevel::Strict,
            };
            let library = client.create_library(&name, level)?;
            println!("Created library {name} ({})", library.info().id);
        }
        Command::Library(LibraryCommand::List) => {
            for l in client.libraries()? {
                println!("{}  {}", l.id, l.name);
            }
        }
        Command::Backup { library, paths, exclude, host } => {
            let library = open(&client, &library)?;
            let host = host.unwrap_or_else(host_name);
            let options = BackupOptions { host, exclude };
            let progress = Arc::new(Bar::default());
            let s = library.backup(&BackupSource::Paths(paths), &options, progress.clone())?;
            progress.clear();
            println!(
                "Snapshot {}: {} new, {} changed, {} unchanged files, {} added",
                short(&s),
                s.stats.files_new,
                s.stats.files_changed,
                s.stats.files_unchanged,
                size(s.stats.added_bytes)
            );
            if s.stats.unreadable_files > 0 {
                println!("{} files could not be read and are missing", s.stats.unreadable_files);
            }
            print_status(&library)?;
        }
        Command::Snapshots { library } => {
            for s in open(&client, &library)?.snapshots()? {
                let mark = if s.signed_by.is_some() { "" } else { "  NOT SIGNED" };
                println!(
                    "{}  {}  {:>10}  {}  {}{mark}",
                    short(&s),
                    time(s.time_ms),
                    size(s.stats.total_bytes),
                    s.host,
                    s.paths.join(", ")
                );
            }
        }
        Command::Ls { library, snapshot, path } => {
            let library = open(&client, &library)?;
            let snapshot = find(&library, &snapshot)?;
            for e in library.list_dir(&snapshot.id, &path)? {
                let slash = if e.kind == EntryKind::Dir { "/" } else { "" };
                println!("{:>10}  {}{slash}", size(e.size), e.name);
            }
        }
        Command::Restore { library, snapshot, target, path } => {
            let library = open(&client, &library)?;
            let snapshot = find(&library, &snapshot)?;
            let progress = Arc::new(Bar::default());
            let stats = library.restore(&snapshot.id, &path, &target, progress.clone())?;
            progress.clear();
            println!(
                "Restored {} files ({}), {} were already up to date",
                stats.files_restored,
                size(stats.bytes_restored),
                stats.files_unchanged
            );
        }
        Command::Status { library } => print_status(&open(&client, &library)?)?,
        Command::Check { library, read_data } => {
            let library = open(&client, &library)?;
            let progress = Arc::new(Bar::default());
            let report = library.check(read_data, progress.clone())?;
            progress.clear();
            println!("{} shards proven", report.shards_ok);
            if report.shards_unreachable > 0 {
                println!("{} shards on nodes that did not answer", report.shards_unreachable);
            }
            let names = client.nodes()?;
            for (id, count) in &report.shards_failed {
                let name = names.iter().find(|n| n.id == *id).map_or("unknown", |n| &n.name);
                println!("{count} shards lost or damaged on node {name}");
            }
            for p in &report.engine_problems {
                println!("{p}");
            }
            print_status(&library)?;
            if !report.shards_failed.is_empty() || !report.engine_problems.is_empty() {
                bail!("the check found problems");
            }
        }
        Command::Forget { library, snapshots } => {
            let library = open(&client, &library)?;
            let ids = snapshots
                .iter()
                .map(|s| find(&library, s).map(|s| s.id))
                .collect::<Result<Vec<_>>>()?;
            let progress = Arc::new(Bar::default());
            let stats = library.forget(&ids, progress.clone())?;
            progress.clear();
            println!("Removed {} snapshots", stats.snapshots_removed);
        }
        Command::Export { library, target, show_password } => {
            let library = open(&client, &library)?;
            library.export(&target)?;
            println!("Exported to {}", target.display());
            if show_password {
                println!("{}", *library.escape_hatch_password());
            }
        }
    }
    Ok(())
}

fn node(client: &Client, command: NodeCommand) -> Result<()> {
    match command {
        NodeCommand::Add { name, pairing } => {
            client.add_node(&NodeEntry {
                id: pairing.node_id,
                name,
                address: pairing.address,
                tier: Tier::Friends,
            })?;
        }
        NodeCommand::List => {
            for s in client.check_nodes()? {
                let state = match (s.free_bytes, s.problem) {
                    (Some(free), _) => format!("online, {} free", size(free)),
                    (None, problem) => format!("offline: {}", problem.unwrap_or_default()),
                };
                println!("{}  {}  {state}", s.node.name, s.node.address);
            }
        }
        NodeCommand::Remove { name } => {
            let nodes = client.nodes()?;
            let node = nodes.iter().find(|n| n.name == name).context("no node with this name")?;
            client.remove_node(&node.id)?;
        }
    }
    Ok(())
}

fn open(client: &Client, arg: &LibraryArg) -> Result<Library> {
    let all = client.libraries()?;
    let matching: Vec<LibraryId> = match &arg.library {
        None => all.iter().map(|l| l.id).collect(),
        Some(s) => {
            all.iter().filter(|l| l.name == *s || l.id.to_string() == *s).map(|l| l.id).collect()
        }
    };
    match matching[..] {
        [id] => Ok(client.open_library(id)?),
        [] => bail!("no such library"),
        _ => bail!("several libraries match, use --library with an id"),
    }
}

fn find(library: &Library, prefix: &str) -> Result<Snapshot> {
    let mut all = library.snapshots()?;
    if prefix == "latest" {
        // Only a signed snapshot may be picked without looking.
        return all.into_iter().find(|s| s.signed_by.is_some()).context("no snapshots yet");
    }
    all.retain(|s| s.id.snapshot.to_string().starts_with(prefix));
    match all.len() {
        1 => Ok(all.remove(0)),
        0 => bail!("no snapshot {prefix}"),
        _ => bail!("several snapshots start with {prefix}"),
    }
}

fn print_status(library: &Library) -> Result<()> {
    let s = library.status()?;
    match s.protection {
        Protection::Empty => println!("Empty: no backup yet"),
        Protection::Protected => {
            println!("Protected: survives the loss of any {} nodes", s.tolerated_failures);
        }
        Protection::Degraded => println!(
            "Degraded: {} of {} objects are missing shards; survives the loss of {} more nodes",
            s.degraded_objects, s.objects, s.tolerated_failures
        ),
        Protection::AtRisk => println!(
            "AT RISK: {} of {} objects cannot be restored with the nodes online now",
            s.unreadable_objects, s.objects
        ),
    }
    Ok(())
}

fn short(s: &Snapshot) -> String {
    s.id.snapshot.to_string()[..8].to_owned()
}

fn host_name() -> String {
    let name = if cfg!(windows) { "COMPUTERNAME" } else { "HOSTNAME" };
    std::env::var(name)
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

/// UTC, as `2026-12-31 23:59`.
fn time(ms: i64) -> String {
    let minutes = ms.div_euclid(60_000);
    let (days, minute) = (minutes.div_euclid(1440), minutes.rem_euclid(1440));
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}Z", minute / 60, minute % 60)
}

/// One status line on standard error, if that is a terminal.
#[derive(Default)]
struct Bar {
    last: Mutex<Option<std::time::Instant>>,
}

impl Bar {
    fn clear(&self) {
        if self.last.lock().is_ok_and(|l| l.is_some()) {
            eprint!("\r\x1b[K");
        }
    }
}

impl Progress for Bar {
    fn update(&self, u: ProgressUpdate) {
        use std::io::IsTerminal;
        let Ok(mut last) = self.last.lock() else { return };
        let recent = last.is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(100));
        if recent || !std::io::stderr().is_terminal() {
            return;
        }
        *last = Some(std::time::Instant::now());
        let show = |v| match u.phase {
            Phase::BackingUp | Phase::Restoring => size(v),
            _ => v.to_string(),
        };
        let total = u.total.map(|t| format!(" of {}", show(t))).unwrap_or_default();
        eprint!("\r\x1b[K{:?}: {}{total}", u.phase, show(u.done));
        let _ = std::io::stderr().flush();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_time() {
        assert_eq!(super::time(0), "1970-01-01 00:00Z");
        assert_eq!(super::time(1_798_761_540_000), "2026-12-31 23:59Z");
        assert_eq!(super::time(951_782_400_000), "2000-02-29 00:00Z");
    }
}
