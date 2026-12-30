//! Exit criterion of milestone M2: backup and restore with the command line
//! client against four node processes, two of which get killed.

use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

struct NodeProcess(Child);

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Cargo does not build binaries of other packages for a test.
fn node_binary() -> PathBuf {
    let status = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "-p", "graviton-node", "--bin", "graviton-node"])
        .status()
        .unwrap();
    assert!(status.success());
    let bin = Path::new(env!("CARGO_BIN_EXE_graviton"));
    bin.with_file_name(format!("graviton-node{}", std::env::consts::EXE_SUFFIX))
}

fn output(command: &mut Command) -> String {
    let out = command.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{command:?}\n{text}\n{}", String::from_utf8_lossy(&out.stderr));
    text.trim().to_owned()
}

fn start_node(binary: &Path, data: &Path) -> (NodeProcess, String) {
    let mut child = Command::new(binary)
        .arg("--data")
        .arg(data)
        .args(["run", "--listen", "127.0.0.1:0"])
        .env("RUST_LOG", "info")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("listens on ") {
        line.clear();
        assert!(log.read_line(&mut line).unwrap() > 0, "node did not start");
    }
    let address = line.trim().rsplit(' ').next().unwrap().to_owned();
    // Keep the pipe drained.
    std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
    (NodeProcess(child), address)
}

#[test]
fn backup_kill_two_nodes_restore() {
    let binary = node_binary();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let cli = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_graviton"));
        c.arg("--home").arg(&home).args(args);
        output(&mut c)
    };

    let device = cli(&["device"]);
    let mut nodes = Vec::new();
    for i in 0..4 {
        let data = dir.path().join(format!("node-{i}"));
        output(Command::new(&binary).arg("--data").arg(&data).args(["allow", &device]));
        let (process, address) = start_node(&binary, &data);
        let pairing =
            output(Command::new(&binary).arg("--data").arg(&data).args(["pair", &address]));
        cli(&["node", "add", &format!("node-{i}"), &pairing]);
        nodes.push(process);
    }
    cli(&["library", "create", "docs"]);

    let source = dir.path().join("Documents");
    fs::create_dir_all(source.join("sub")).unwrap();
    let big: Vec<u8> =
        (0u32..1_500_000).flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
    fs::write(source.join("big.bin"), &big).unwrap();
    fs::write(source.join("sub/note.txt"), "hello").unwrap();
    let out = cli(&["backup", source.to_str().unwrap()]);
    assert!(out.contains("2 new") && out.contains("survives the loss of any 2 nodes"), "{out}");

    // Kill, not shut down.
    nodes.truncate(2);
    let out = cli(&["status"]);
    assert!(out.starts_with("Degraded"), "{out}");
    let target = dir.path().join("restored");
    cli(&["restore", "latest", target.to_str().unwrap()]);
    let mut restored = target;
    while !restored.join("big.bin").exists() {
        let mut entries = fs::read_dir(&restored).unwrap();
        restored = entries.next().unwrap().unwrap().path();
    }
    assert!(fs::read(restored.join("big.bin")).unwrap() == big);
    assert_eq!(fs::read_to_string(restored.join("sub/note.txt")).unwrap(), "hello");
}
