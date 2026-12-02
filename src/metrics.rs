//! The agent's `/metrics`: each client's last handshake and bytes, read from its pool's interface at
//! the scrape.

use crate::plan::{Outcome, Planned};
use anyhow::{Context, Result};
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use sliplib_awg::genl::AwgClient;
use sliplib_awg::handshake::{PeerStats, dump_peers};
use sliplib_runtime::metrics::{Page, Rendering};
use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Scrapes served at once; past it a client waits in the listen backlog.
const SCRAPES: NonZeroUsize = NonZeroUsize::new(4).unwrap();
/// Netlink cannot cancel a request, so one that never answers would hold its scrape for good.
const DUMP_TIMEOUT: Duration = Duration::from_secs(2);

/// Each running pool by its interface: the pool's name and its clients' names by public key.
pub type Clients = BTreeMap<String, (String, BTreeMap<String, String>)>;

/// Each interface's peers as the kernel dumps them, by public key.
pub type Dumps = BTreeMap<String, HashMap<String, PeerStats>>;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ClientLabels {
    pool: String,
    client: String,
}

/// The clients of the running pools of `planned`.
pub fn clients(planned: &[Planned]) -> Clients {
    planned
        .iter()
        .filter_map(|planned| match &planned.outcome {
            Outcome::Run(entry) => {
                let names = entry
                    .peers
                    .iter()
                    .map(|peer| {
                        (
                            peer.public_key.clone(),
                            peer.name.clone().unwrap_or_default(),
                        )
                    })
                    .collect();
                Some((entry.name.clone(), (planned.pool.clone(), names)))
            }
            Outcome::Refused { .. } => None,
        })
        .collect()
}

/// The series of `clients`, valued from `dumps`.
pub fn registry(clients: &Clients, dumps: &Dumps) -> Registry {
    let last_handshake = Family::<ClientLabels, Gauge>::default();
    let received = Family::<ClientLabels, Counter>::default();
    let transmitted = Family::<ClientLabels, Counter>::default();
    for (interface, (pool, names)) in clients {
        let Some(dump) = dumps.get(interface) else {
            continue;
        };
        for (key, name) in names {
            let Some(stats) = dump.get(key) else {
                continue;
            };
            let labels = ClientLabels {
                pool: pool.clone(),
                client: name.clone(),
            };
            if stats.last_handshake > 0 {
                last_handshake
                    .get_or_create(&labels)
                    .set(i64::try_from(stats.last_handshake).unwrap_or(i64::MAX));
            }
            received.get_or_create(&labels).inc_by(stats.rx_bytes);
            transmitted.get_or_create(&labels).inc_by(stats.tx_bytes);
        }
    }
    let mut registry = Registry::with_prefix("slipmesh_roadwarriors");
    registry.register(
        "last_handshake_timestamp_seconds",
        "When the client last completed a handshake",
        last_handshake,
    );
    registry.register("receive_bytes", "Bytes received from the client", received);
    registry.register("transmit_bytes", "Bytes sent to the client", transmitted);
    registry
}

/// Each interface of `clients` as the kernel dumps it, on a socket of the scrape's own.
async fn dump(clients: &Clients) -> Result<Dumps> {
    let mut awg = AwgClient::connect().context("failed to open the amneziawg netlink family")?;
    let mut dumps = Dumps::new();
    for interface in clients.keys() {
        let peers = dump_peers(&mut awg, interface)
            .await
            .with_context(|| format!("failed to dump interface {interface}"))?;
        dumps.insert(interface.clone(), peers);
    }
    Ok(dumps)
}

/// Serves `/metrics` on `listener` for the clients `clients` last held, until the process ends.
pub async fn serve(listener: TcpListener, clients: watch::Receiver<Clients>) {
    sliplib_runtime::metrics::serve(listener, SCRAPES, move |path| {
        (path == "/metrics").then(|| {
            let clients = clients.borrow().clone();
            let page: Rendering<anyhow::Error> = Box::pin(async move {
                let dumps = tokio::time::timeout(DUMP_TIMEOUT, dump(&clients))
                    .await
                    .context("the dump timed out")??;
                Ok(Page::openmetrics(&registry(&clients, &dumps))?)
            });
            page
        })
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sliplib_config::awg::InterfaceEntry;
    use sliplib_secrets::wireguard::PrivateKey;

    fn planned(pool: &str, outcome: Outcome) -> Planned {
        Planned {
            pool: pool.to_owned(),
            outcome,
        }
    }

    fn named(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, name)| ((*key).to_owned(), (*name).to_owned()))
            .collect()
    }

    #[test]
    fn the_clients_are_each_running_pools_by_its_interface() {
        let entry: InterfaceEntry = serde_json::from_value(json!({
            "name": "rw-north",
            "listen_port": 51820,
            "addresses": [],
            "obfuscation": {},
            "private_key": PrivateKey::generate().expose(),
            "peers": [
                {"public_key": "AAAA", "name": "laptop"},
                {"public_key": "BBBB", "name": "phone"},
            ],
        }))
        .unwrap();
        let refused = Outcome::Refused {
            reason: "Overlap",
            message: "the pool's network overlaps".to_owned(),
        };
        assert_eq!(
            clients(&[
                planned("north", Outcome::Run(Box::new(entry))),
                planned("south", refused)
            ]),
            Clients::from([(
                "rw-north".to_owned(),
                (
                    "north".to_owned(),
                    named(&[("AAAA", "laptop"), ("BBBB", "phone")])
                )
            )])
        );
    }

    #[test]
    fn each_client_has_its_bytes_and_its_handshake_once_it_had_one() {
        let clients = Clients::from([(
            "rw-north".to_owned(),
            (
                "north".to_owned(),
                named(&[("AAAA", "laptop"), ("BBBB", "phone")]),
            ),
        )]);
        let stats = |last_handshake, rx_bytes, tx_bytes| PeerStats {
            last_handshake,
            rx_bytes,
            tx_bytes,
        };
        let dumps = Dumps::from([(
            "rw-north".to_owned(),
            HashMap::from([
                ("AAAA".to_owned(), stats(1_700_000_000, 5, 7)),
                ("BBBB".to_owned(), stats(0, 0, 0)),
                ("CCCC".to_owned(), stats(1_700_000_000, 1, 1)),
            ]),
        )]);
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry(&clients, &dumps)).unwrap();
        for series in [
            r#"slipmesh_roadwarriors_last_handshake_timestamp_seconds{pool="north",client="laptop"} 1700000000"#,
            r#"slipmesh_roadwarriors_receive_bytes_total{pool="north",client="laptop"} 5"#,
            r#"slipmesh_roadwarriors_transmit_bytes_total{pool="north",client="laptop"} 7"#,
            r#"slipmesh_roadwarriors_receive_bytes_total{pool="north",client="phone"} 0"#,
            r#"slipmesh_roadwarriors_transmit_bytes_total{pool="north",client="phone"} 0"#,
        ] {
            assert!(text.contains(series), "{series} in {text}");
        }
        // A handshake of 0 is none: as a timestamp it would read as 1970.
        assert!(
            !text.contains(r#"last_handshake_timestamp_seconds{pool="north",client="phone"}"#),
            "{text}"
        );
        // A peer the kernel holds that no client of the pool is has no name to go by.
        assert_eq!(text.matches("client=").count(), 5, "{text}");
    }
}
