//! The `keyp` command-line entry point: `keygen`, `send`, and `recv`.
//!
//! This is glue. It loads the local identity, opens a QUIC connection via `keyp-transport`, and runs
//! the file protocol from `keyp-core` over the connection's streams. End-to-end behaviour is
//! covered by the integration test; the building blocks are unit-tested in their own crates.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keyp_core::{receive_file, send_file, ReceiveResult};
use keyp_identity::Identity;
use keyp_transport::{connect, Server};
use keyp_wire::FileEntry;

#[derive(Parser)]
#[command(name = "keyp", about = "Secure 1:1 P2P file transfer by key", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate (and store) this machine's identity, then print its fingerprint.
    Keygen,
    /// Send a file: listen for one receiver and transfer it.
    Send {
        /// File to send.
        path: PathBuf,
        /// Address to listen on.
        #[arg(long, default_value = "0.0.0.0:4242")]
        listen: SocketAddr,
    },
    /// Receive a file from a sender.
    Recv {
        /// Sender address to connect to.
        #[arg(long)]
        connect: SocketAddr,
        /// Directory to save the received file in.
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Accept the transfer without prompting.
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen => keygen(),
        Command::Send { path, listen } => send(path, listen).await,
        Command::Recv { connect, out, yes } => recv(connect, out, yes).await,
    }
}

fn keygen() -> Result<()> {
    let identity = load_or_generate()?;
    println!("identity ready");
    println!("fingerprint: {}", identity.fingerprint());
    Ok(())
}

async fn send(path: PathBuf, listen: SocketAddr) -> Result<()> {
    let identity = load_or_generate()?;
    let server = Server::bind(listen, &identity)?;
    println!("listening on {}", server.local_addr()?);
    println!("your fingerprint: {}", identity.fingerprint());
    println!("waiting for the receiver to connect...");

    let connection = server.accept().await?;
    let (mut tx, mut rx) = connection.accept_bi().await?;
    send_file(&mut tx, &mut rx, &path).await?;
    println!("done.");
    Ok(())
}

async fn recv(addr: SocketAddr, out: PathBuf, yes: bool) -> Result<()> {
    let connection = connect(addr).await?;
    match connection.peer_fingerprint() {
        Some(fp) => println!("sender fingerprint: {fp}"),
        None => println!("warning: sender presented no certificate"),
    }

    let (mut tx, mut rx) = connection.open_bi().await?;
    let decide = |offer: &FileEntry| accept_offer(offer, yes);
    match receive_file(&mut tx, &mut rx, &out, decide).await? {
        ReceiveResult::Rejected => println!("declined."),
        ReceiveResult::Completed {
            offer,
            path,
            verified,
        } => {
            let status = if verified { "verified" } else { "MISMATCH" };
            println!("received {} ({} bytes) [{status}]", offer.name, offer.size);
            println!("saved to {}", path.display());
        }
    }
    Ok(())
}

/// Show the offer and decide whether to accept it (prompting unless `yes`).
fn accept_offer(offer: &FileEntry, yes: bool) -> bool {
    println!("incoming file: {} ({} bytes)", offer.name, offer.size);
    if yes {
        return true;
    }
    print!("accept? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

/// Load the stored identity, creating and saving a new one on first run.
fn load_or_generate() -> Result<Identity> {
    let path = identity_path()?;
    if path.exists() {
        return Identity::load(&path);
    }
    let identity = Identity::generate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    identity.save(&path)?;
    Ok(identity)
}

/// Path to the stored identity in the per-OS config directory.
fn identity_path() -> Result<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "keyp")
        .context("could not determine a config directory")?;
    Ok(dirs.config_dir().join("identity.pem"))
}
