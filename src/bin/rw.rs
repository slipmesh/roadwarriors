//! The client tool: adds and removes a pool's clients in its manifest, and prints a client's config.

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use k8s_openapi::api::core::v1::Secret;
use roadwarriors::client::{self, NewClient};
use roadwarriors::crd::RoadwarriorPool;
use sliplib_secrets::wireguard::PrivateKey;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(version, about = "The road warrior client tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Add a client to the pool's manifest. Without --public-key a key is generated, and the
    /// config that holds it is printed once: it is kept nowhere else.
    Add {
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        name: String,
        /// Comma-separated; a bare address is a host.
        #[arg(long)]
        allowed_ips: String,
        /// Comma-separated, in the order they are tried.
        #[arg(long, value_delimiter = ',')]
        groups: Vec<String>,
        /// The client's own key, whose private half stays with it.
        #[arg(long)]
        public_key: Option<String>,
        #[command(flatten)]
        print: Print,
    },
    /// Remove a client from the pool's manifest.
    Remove {
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Print a client's config; its private key is a placeholder unless given.
    Config {
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        name: String,
        /// The client's private key, from a file or, as `-`, from stdin: never on the command
        /// line, where shell history and the process list keep it.
        #[arg(long)]
        private_key_file: Option<PathBuf>,
        #[command(flatten)]
        print: Print,
    },
}

#[derive(Args)]
struct Print {
    /// The pool's Secret manifest, decrypted; `-` reads it from stdin.
    #[arg(long)]
    secret: Option<PathBuf>,
    /// The host or address the config dials in place of the pool's `endpoint`.
    #[arg(long)]
    endpoint: Option<String>,
    /// Print the config as a QR code too.
    #[arg(long)]
    qr: bool,
    /// Swap the QR code's dark and light modules, for a scanner that refuses a dark terminal's.
    #[arg(long, requires = "qr")]
    invert: bool,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Add {
            pool: path,
            name,
            allowed_ips,
            groups,
            public_key,
            print,
        } => {
            let mut pool = read_pool(&path)?;
            let secret = print.secret.as_deref().map(read_secret).transpose()?;
            let new = NewClient {
                name: &name,
                allowed_ips: &allowed_ips,
                groups,
                public_key: public_key.as_deref(),
            };
            let config = client::add(&mut pool, new, secret.as_ref(), print.endpoint.as_deref())?;
            write_pool(&path, &pool)?;
            eprintln!("added client {name:?} to {}", path.display());
            if let Some(text) = config {
                show(&text, &print)?;
            }
        }
        Command::Remove { pool: path, name } => {
            let mut pool = read_pool(&path)?;
            let removed = client::remove(&mut pool, &name)?;
            write_pool(&path, &pool)?;
            eprintln!(
                "removed client {name:?} (publicKey {}) from {}",
                removed.public_key,
                path.display()
            );
        }
        Command::Config {
            pool: path,
            name,
            private_key_file,
            print,
        } => {
            let pool = read_pool(&path)?;
            let secret_path = print.secret.as_deref().context(
                "--secret is required: the config carries the pool's key and obfuscation",
            )?;
            anyhow::ensure!(
                !(is_stdin(secret_path) && private_key_file.as_deref().is_some_and(is_stdin)),
                "--secret and --private-key-file cannot both read stdin: give one of them a file"
            );
            let secret = read_secret(secret_path)?;
            let private_key = private_key_file
                .as_deref()
                .map(|path| read_input(path).map(|text| PrivateKey::from(text.trim())))
                .transpose()?;
            let text = client::config(
                &pool,
                &secret,
                &name,
                private_key.as_ref(),
                print.endpoint.as_deref(),
            )?;
            show(&text, &print)?;
        }
    }
    Ok(())
}

fn show(text: &str, print: &Print) -> Result<()> {
    println!("{text}");
    if print.qr {
        println!("\n{}", client::render_qr(text, print.invert)?);
    }
    Ok(())
}

fn read_pool(path: &Path) -> Result<RoadwarriorPool> {
    Ok(sliplib_yaml::read(path)?)
}

fn write_pool(path: &Path, pool: &RoadwarriorPool) -> Result<()> {
    let text = sliplib_yaml::to_string(pool)?;
    sliplib_fs::replace_file(path, &text).with_context(|| format!("writing {}", path.display()))
}

fn read_secret(path: &Path) -> Result<Secret> {
    let text = read_input(path)?;
    sliplib_yaml::from_str(&text).with_context(|| format!("{} is not a Secret", path.display()))
}

fn is_stdin(path: &Path) -> bool {
    path == Path::new("-")
}

/// A file, or stdin for `-`.
fn read_input(path: &Path) -> Result<String> {
    if is_stdin(path) {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("reading stdin")?;
        return Ok(text);
    }
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}
