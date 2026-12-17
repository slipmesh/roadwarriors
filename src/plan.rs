//! What the agent makes of its node's pools, before it touches the kernel: each local pool as the
//! interface it runs, or the refusal its status carries, and the interfaces of its prefix that no
//! running pool names. A refused pool runs no interface.

use crate::check::{self, NodeNetworks};
use crate::crd::RoadwarriorPool;
use crate::secret;
use k8s_openapi::api::core::v1::Secret;
use sliplib_config::Prefix;
use sliplib_config::awg::{InterfaceEntry, PeerEntry};

/// The reason of a pool whose Secret is missing or refused.
pub const SECRET_UNREADABLE: &str = "SecretUnreadable";

/// One pool that names the node.
#[derive(Debug, PartialEq)]
pub struct Planned {
    pub pool: String,
    pub outcome: Outcome,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Run(Box<InterfaceEntry>),
    Refused {
        reason: &'static str,
        message: String,
    },
}

/// Each pool that names `node`, checked against the node and the node's other pools, with the
/// Secret of `secrets` it names, and each running one marked with `uplink_mark`.
pub fn plan(
    pools: &[RoadwarriorPool],
    secrets: &[Secret],
    node: &str,
    networks: &NodeNetworks,
    prefix: &str,
    uplink_mark: Option<u32>,
) -> Vec<Planned> {
    let local: Vec<&RoadwarriorPool> = pools
        .iter()
        .filter(|pool| pool.spec.nodes.iter().any(|named| named == node))
        .collect();
    local
        .iter()
        .map(|pool| {
            let name = pool.metadata.name.clone().unwrap_or_default();
            let others: Vec<&RoadwarriorPool> = local
                .iter()
                .copied()
                .filter(|other| other.metadata.name != pool.metadata.name)
                .collect();
            let outcome = match check::check(pool, prefix, networks, &others) {
                Err(refusal) => Outcome::Refused {
                    reason: refusal.reason(),
                    message: refusal.to_string(),
                },
                Ok(interface) => match held(pool, secrets) {
                    Ok(held) => Outcome::Run(Box::new(entry(pool, interface, held, uplink_mark))),
                    Err(error) => Outcome::Refused {
                        reason: SECRET_UNREADABLE,
                        message: format!("{error:#}"),
                    },
                },
            };
            Planned {
                pool: name,
                outcome,
            }
        })
        .collect()
}

/// The pool's Secret, found by the name the pool gives it.
fn held(pool: &RoadwarriorPool, secrets: &[Secret]) -> anyhow::Result<secret::PoolSecret> {
    let found = secrets
        .iter()
        .find(|held| held.metadata.name.as_deref() == Some(pool.spec.secret_name.as_str()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no Secret {:?} in the namespace {}",
                pool.spec.secret_name,
                secret::NAMESPACE
            )
        })?;
    secret::read(found)
}

fn entry(
    pool: &RoadwarriorPool,
    interface: String,
    held: secret::PoolSecret,
    uplink_mark: Option<u32>,
) -> InterfaceEntry {
    let networks = std::iter::once(&pool.spec.address).chain(&pool.spec.address6);
    InterfaceEntry {
        name: interface,
        listen_port: pool.spec.port,
        addresses: check::parsed(networks).into_iter().map(Prefix).collect(),
        private_key: held.private_key,
        obfuscation: held.obfuscation,
        mtu: None,
        fwmark: uplink_mark,
        peers: pool
            .spec
            .clients
            .iter()
            .map(|client| PeerEntry {
                public_key: client.public_key.clone(),
                name: Some(client.name.clone()),
                endpoint: None,
                allowed_ips: Some(
                    check::parsed(&client.allowed_ips)
                        .into_iter()
                        .map(Prefix)
                        .collect(),
                ),
                persistent_keepalive: None,
            })
            .collect(),
    }
}

/// The `amneziawg` links of `prefix`, of `links` as the kernel lists them by name and index, that
/// no running pool names.
pub fn stale<'a>(
    links: &'a [(String, u32)],
    prefix: &str,
    planned: &[Planned],
) -> Vec<&'a (String, u32)> {
    let named: Vec<&str> = planned
        .iter()
        .filter_map(|planned| match &planned.outcome {
            Outcome::Run(entry) => Some(entry.name.as_str()),
            Outcome::Refused { .. } => None,
        })
        .collect();
    links
        .iter()
        .filter(|(name, _)| name.starts_with(prefix) && !named.contains(&name.as_str()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sliplib_config::Obfuscation;
    use sliplib_secrets::wireguard::PrivateKey;

    fn pool(name: &str, nodes: &[&str], address: &str, clients: Value) -> RoadwarriorPool {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorPool",
            "metadata": {"name": name},
            "spec": {
                "nodes": nodes,
                // A port of its own: two local pools on one would clash.
                "port": if name == "north" { 51820 } else { 51821 },
                "address": address,
                "endpoint": "node-a.example.com",
                "secretName": name,
                "clients": clients,
            },
        }))
        .unwrap()
    }

    fn client(name: &str, allowed_ips: &[&str]) -> Value {
        json!({
            "publicKey": format!("{:A<43}=", name.to_uppercase()),
            "name": name,
            "allowedIPs": allowed_ips,
            "groups": ["all"],
        })
    }

    fn north() -> RoadwarriorPool {
        let mut north = pool(
            "north",
            &["node-b", "node-a"],
            "203.0.113.1/27",
            json!([
                client("laptop", &["203.0.113.5/32", "2001:db8:0:1::5/128"]),
                client("phone", &["203.0.113.6/32"]),
            ]),
        );
        north.spec.address6 = Some("2001:db8:0:1::1/64".to_owned());
        north.spec.secret_name = "north-key".to_owned();
        north
    }

    fn secret_of(name: &str, key: &PrivateKey) -> Secret {
        let mut secret = secret::plain(name);
        secret.data.as_mut().unwrap().insert(
            secret::PRIVATE_KEY.to_owned(),
            k8s_openapi::ByteString(key.expose().as_bytes().to_vec()),
        );
        secret.data.as_mut().unwrap().insert(
            "awg.obfuscation.jc".to_owned(),
            k8s_openapi::ByteString(b"4".to_vec()),
        );
        secret
    }

    fn networks() -> NodeNetworks {
        NodeNetworks {
            internal_ips: vec!["192.0.2.10".parse().unwrap()],
            pod_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
            service_cidrs: vec!["198.18.0.0/16".parse().unwrap()],
        }
    }

    fn reason(planned: &Planned) -> &'static str {
        match &planned.outcome {
            Outcome::Refused { reason, .. } => reason,
            Outcome::Run(_) => panic!("{planned:?} runs"),
        }
    }

    #[test]
    fn a_pool_that_names_the_node_runs_its_clients_on_its_interface() {
        let key = PrivateKey::generate();
        let secrets = [
            secret_of("south", &PrivateKey::generate()),
            secret_of("north-key", &key),
        ];
        let planned = plan(&[north()], &secrets, "node-a", &networks(), "rw-", None);
        let [
            Planned {
                pool,
                outcome: Outcome::Run(entry),
            },
        ] = planned.as_slice()
        else {
            panic!("{planned:?}");
        };
        assert_eq!(pool, "north");
        assert_eq!(entry.name, "rw-north");
        assert_eq!(entry.listen_port, 51820);
        let addresses: Vec<String> = entry.addresses.iter().map(|a| a.0.to_string()).collect();
        assert_eq!(addresses, ["203.0.113.1/27", "2001:db8:0:1::1/64"]);
        // The Secret the pool names, not another.
        assert_eq!(entry.private_key, key);
        assert_eq!(
            entry.obfuscation,
            Obfuscation {
                jc: Some(4),
                ..Obfuscation::default()
            }
        );
        assert_eq!(entry.mtu, None);
        // Tracked, by their addresses; dialed by nobody, so sent no keepalive.
        let peers: Vec<_> = entry
            .peers
            .iter()
            .map(|peer| {
                assert!(peer.endpoint.is_none() && peer.persistent_keepalive.is_none());
                let ips: Vec<String> = peer
                    .allowed_ips
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|ip| ip.0.to_string())
                    .collect();
                (peer.name.clone().unwrap(), peer.public_key.clone(), ips)
            })
            .collect();
        assert_eq!(
            peers,
            [
                (
                    "laptop".to_owned(),
                    format!("{:A<43}=", "LAPTOP"),
                    vec![
                        "203.0.113.5/32".to_owned(),
                        "2001:db8:0:1::5/128".to_owned()
                    ]
                ),
                (
                    "phone".to_owned(),
                    format!("{:A<43}=", "PHONE"),
                    vec!["203.0.113.6/32".to_owned()]
                ),
            ]
        );
    }

    // On another node, the same network is no clash: only the node's own pools are its others.
    #[test]
    fn a_pool_that_names_another_node_is_none_of_this_ones() {
        let key = PrivateKey::generate();
        let south = pool("south", &["node-b"], "203.0.113.1/27", json!([]));
        let secrets = [secret_of("north-key", &key), secret_of("south", &key)];
        let planned = plan(
            &[north(), south],
            &secrets,
            "node-a",
            &networks(),
            "rw-",
            None,
        );
        let runs: Vec<_> = planned
            .iter()
            .map(|p| (p.pool.as_str(), matches!(p.outcome, Outcome::Run(_))))
            .collect();
        assert_eq!(runs, [("north", true)]);
    }

    // Held against itself, every pool would overlap.
    #[test]
    fn a_pool_is_checked_against_the_nodes_other_pools_and_not_itself() {
        let key = PrivateKey::generate();
        let south = pool("south", &["node-a"], "203.0.113.65/27", json!([]));
        let secrets = [secret_of("north-key", &key), secret_of("south", &key)];
        let planned = plan(
            &[north(), south],
            &secrets,
            "node-a",
            &networks(),
            "rw-",
            None,
        );
        assert!(
            planned.iter().all(|p| matches!(p.outcome, Outcome::Run(_))),
            "{planned:?}"
        );

        // A clash refuses both.
        let clash = pool("clash", &["node-a"], "203.0.113.1/27", json!([]));
        let secrets = [secret_of("north-key", &key), secret_of("clash", &key)];
        let planned = plan(
            &[north(), clash],
            &secrets,
            "node-a",
            &networks(),
            "rw-",
            None,
        );
        let reasons: Vec<_> = planned.iter().map(reason).collect();
        assert_eq!(reasons, ["Overlap", "Overlap"]);
    }

    #[test]
    fn every_running_pool_is_marked_with_the_nodes_uplink_mark_and_left_unmarked_without_it() {
        let secrets = [secret_of("north-key", &PrivateKey::generate())];
        for mark in [Some(0x10_0000), None] {
            let planned = plan(&[north()], &secrets, "node-a", &networks(), "rw-", mark);
            let Outcome::Run(entry) = &planned[0].outcome else {
                panic!("{planned:?}");
            };
            assert_eq!(entry.fwmark, mark);
        }
    }

    #[test]
    fn a_pool_is_refused_by_its_check_or_its_secret() {
        let key = PrivateKey::generate();
        let long = pool("abcdefghijklm", &["node-a"], "203.0.113.1/27", json!([]));
        let planned = plan(
            &[long],
            &[secret_of("abcdefghijklm", &key)],
            "node-a",
            &networks(),
            "rw-",
            None,
        );
        assert_eq!(reason(&planned[0]), "NameTooLong");

        let planned = plan(&[north()], &[], "node-a", &networks(), "rw-", None);
        assert_eq!(reason(&planned[0]), SECRET_UNREADABLE);

        let mut keyless = secret_of("north-key", &key);
        keyless.data.as_mut().unwrap().remove(secret::PRIVATE_KEY);
        let planned = plan(&[north()], &[keyless], "node-a", &networks(), "rw-", None);
        assert_eq!(reason(&planned[0]), SECRET_UNREADABLE);
        let Outcome::Refused { message, .. } = &planned[0].outcome else {
            unreachable!()
        };
        assert!(message.contains(secret::PRIVATE_KEY), "{message}");
    }

    // A refused pool is an absent one: its link goes with the rest.
    #[test]
    fn a_link_of_the_prefix_that_no_running_pool_names_is_stale() {
        let key = PrivateKey::generate();
        let south = pool("south", &["node-a"], "203.0.113.65/27", json!([]));
        // north runs; south is refused, its Secret missing.
        let planned = plan(
            &[north(), south],
            &[secret_of("north-key", &key)],
            "node-a",
            &networks(),
            "rw-",
            None,
        );
        let links: Vec<(String, u32)> = ["rw-north", "rw-south", "rw-gone", "mesh-b", "wg0"]
            .iter()
            .zip(1..)
            .map(|(name, index)| ((*name).to_owned(), index))
            .collect();
        let stale: Vec<_> = stale(&links, "rw-", &planned);
        assert_eq!(
            stale,
            [&("rw-south".to_owned(), 2), &("rw-gone".to_owned(), 3)]
        );
    }
}
