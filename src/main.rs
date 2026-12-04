//! The road warrior agent.

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use kube::CustomResourceExt;
use roadwarriors::crd;

#[derive(Parser)]
#[command(version, about = "The road warrior agent")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the CRD of `kind`, as `deploy/` holds it.
    Crd { kind: Kind },
    /// Run every pool that names this node, the node named by `NODE_NAME`.
    #[cfg(target_os = "linux")]
    Run {
        /// What the pools' interfaces are named after, before the pool's name; the agent owns
        /// every `amneziawg` interface that starts with it.
        #[arg(long)]
        interface_prefix: String,
        /// Where `/metrics` is served.
        #[arg(long)]
        metrics: std::net::SocketAddr,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Pool,
    Group,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Crd { kind } => {
            let crd = match kind {
                Kind::Pool => crd::RoadwarriorPool::crd(),
                Kind::Group => crd::RoadwarriorGroup::crd(),
            };
            print!("{}", sliplib_yaml::to_string(&crd)?);
        }
        #[cfg(target_os = "linux")]
        Command::Run {
            interface_prefix,
            metrics,
        } => run(interface_prefix, metrics)?,
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn run(prefix: String, listen: std::net::SocketAddr) -> Result<()> {
    use anyhow::Context;
    use roadwarriors::metrics;
    use sliplib_kube::ApiTimeouts;
    use std::time::Duration;
    use tokio::sync::watch;

    /// Well inside the kubelet's default grace period of 30 s.
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
    const API_TIMEOUTS: ApiTimeouts = ApiTimeouts {
        watch_secs: 60,
        read: Duration::from_secs(65),
    };

    sliplib_runtime::init_tracing();
    tracing::info!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
    sliplib_kube::run(
        "roadwarriors",
        SHUTDOWN_TIMEOUT,
        API_TIMEOUTS,
        move |agent, shutdown| async move {
            let listener = sliplib_runtime::metrics::bind(listen)
                .with_context(|| format!("failed to bind the metrics socket to {listen}"))?;
            tracing::info!(%listen, "metrics endpoint listening");
            let (clients, scraped) = watch::channel(metrics::Clients::new());
            tokio::spawn(metrics::serve(listener, scraped));
            roadwarriors::agent::run(agent, shutdown, &API_TIMEOUTS, &prefix, &clients).await
        },
    )
    .await?;
    Ok(())
}
