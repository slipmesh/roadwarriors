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
    }
    Ok(())
}
