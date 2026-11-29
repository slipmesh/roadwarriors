//! The client tool: adds and removes a pool's clients in its manifest, prints a client's config, and
//! prints or edits the pool's Secret.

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
        #[arg(long, value_delimiter = ',', required = true)]
        groups: Vec<String>,
        /// The client's own key, whose private half stays with it: no config is printed, so
        /// nothing that prints one goes with it.
        #[arg(long, conflicts_with_all = ["secret", "endpoint", "qr", "invert"])]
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
    /// Print the pool's Secret: a new one with --plain, or the one read from <SECRET> with each
    /// --set applied.
    Secret {
        #[arg(long)]
        pool: PathBuf,
        /// A new Secret for a pool of plain WireGuard, its key generated.
        #[arg(long, conflicts_with_all = ["secret", "set"])]
        plain: bool,
        /// `<key>=<value>`, repeatable: `awg.obfuscation.<field>=<value>` sets a field and an empty
        /// value removes it. `awg.private_key` takes only `new`, which generates a key, and
        /// `awg.obfuscation.header_protection_key` only `new` or an empty value.
        #[arg(long, requires = "secret")]
        set: Vec<String>,
        /// The pool's Secret manifest, decrypted; `-` reads it from stdin.
        secret: Option<PathBuf>,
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
            // The printed config is the only copy of a generated key: nothing that can fail is
            // left between writing the manifest and printing it.
            let shown = config.map(|text| shown(&text, &print)).transpose()?;
            write_pool(&path, &pool)?;
            eprintln!("added client {name:?} to {}", path.display());
            if let Some(shown) = shown {
                print!("{shown}");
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
        Command::Secret {
            pool: path,
            plain,
            set,
            secret,
        } => {
            let pool = read_pool(&path)?;
            client::valid(&pool)?;
            let printed = match (plain, secret) {
                (true, _) => roadwarriors::secret::plain(&pool.spec.secret_name),
                (false, Some(input)) => {
                    let held = read_secret(&input)?;
                    roadwarriors::secret::of(&pool, &held)?;
                    roadwarriors::secret::edit(held, &set)?
                }
                (false, None) => anyhow::bail!(
                    "a new Secret with obfuscation needs the next sliplib release, which mints one: \
                     give --plain for plain WireGuard, or the Secret to edit"
                ),
            };
            print!("{}", sliplib_yaml::to_string(&printed)?);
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
            print!("{}", shown(&text, &print)?);
        }
    }
    Ok(())
}

/// The config, and its QR code if asked for, as printed.
fn shown(text: &str, print: &Print) -> Result<String> {
    let mut shown = format!("{text}\n");
    if print.qr {
        shown.push_str(&format!("\n{}\n", client::render_qr(text, print.invert)?));
    }
    Ok(shown)
}

fn read_pool(path: &Path) -> Result<RoadwarriorPool> {
    sliplib_yaml::read(path).with_context(|| format!("{} is not a RoadwarriorPool", path.display()))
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
