//! probe all <dir>                       every check, one line per step
//! probe dataset <dir> <files> <kib>     test files
//! probe backup <work> <src> [abort-after-n-files]
//! probe verify <work> <src>             restore and compare
//! probe serve                           node for `remote`, prints key and port
//! probe remote <node-id> <ip:port>

use std::{path::Path, sync::Arc};

use anyhow::{Result, bail, ensure};
use graviton_probe::{DirProvider, FileProvider, backup_provider, remote_node, restore_hashes, run_all};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a[..] {
        ["all", dir] => {
            let steps = run_all(dir.into());
            for s in &steps {
                println!("{} {:<36} {:>6} ms  {}", if s.ok { "ok  " } else { "FAIL" }, s.name, s.millis, s.detail);
            }
            ensure!(steps.iter().all(|s| s.ok), "some checks failed");
        }
        ["dataset", dir, n, kib] => graviton_probe::write_dataset(Path::new(dir), n.parse()?, kib.parse()?)?,
        ["backup", work, src, ref rest @ ..] => {
            let mut p = DirProvider::new(Path::new(src));
            p.abort_after = rest.first().map(|n| n.parse()).transpose()?;
            println!("{}", backup_provider(work.into(), Arc::new(p))?);
        }
        ["verify", work, src] => {
            let got = restore_hashes(work.into())?;
            let files = DirProvider::new(Path::new(src)).files();
            ensure!(files.len() == got.len(), "{} files expected, {} restored", files.len(), got.len());
            for f in files {
                let want = blake3::hash(&std::fs::read(Path::new(src).join(&f.path))?).to_hex().to_string();
                ensure!(got.get(&f.path) == Some(&want), "{} differs", f.path);
            }
            println!("{} files restored, all identical", got.len());
        }
        ["serve"] => graviton_probe::serve_forever()?,
        ["remote", node, addr] => println!("{}", remote_node(node.into(), addr.into(), 16)?),
        _ => bail!("usage: see src/main.rs"),
    }
    Ok(())
}
