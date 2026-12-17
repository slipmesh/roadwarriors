//! What the nodes of a pool tell each other about the clients connected to them: who is connected
//! and since which handshake, so that a node whose client has moved on drops its routes at once
//! rather than 180 s after the client's last handshake with it.

use crate::crd::RoadwarriorPool;
use sliplib_awg::handshake::ReconcileSnapshot;
use std::collections::BTreeMap;

/// A client, by its interface and public key, with a time in Unix seconds.
pub type Since = BTreeMap<(String, String), u64>;

/// This node's `since` of each connected client, from those it holds, the loop's `snapshot` and
/// `elsewhere`, the latest `since` of the other nodes.
///
/// A snapshot from before the loop's first pass, which a restart of the loop starts with, counts
/// for nothing: it would read as nobody connected. A client whose handshake reads 0 is connected
/// but its interface has not been read yet, so it keeps the `since` held and has none to publish
/// without one. A client's `since` is the handshake at which it was first seen connected; one
/// other node's later `since` that this node's last handshake still follows means the client came
/// back before this node saw it leave, and raises it.
pub fn since_values(held: &Since, snapshot: &ReconcileSnapshot, elsewhere: &Since) -> Since {
    if snapshot.taken_unix == 0 {
        return held.clone();
    }
    snapshot
        .connected
        .iter()
        .filter_map(|(client, &handshake)| {
            let since = match (held.get(client), handshake) {
                (None, 0) => return None,
                (None, handshake) => handshake,
                (Some(&held), 0) => held,
                (Some(&held), handshake) => match elsewhere.get(client) {
                    Some(&other) if other > held && handshake > other => handshake,
                    _ => held,
                },
            };
            Some((client.clone(), since))
        })
        .collect()
}

/// The latest `since` of each client among the entries of `pools` that are not `node`'s, by the
/// interface `prefix` and the pool's name make.
pub fn elsewhere(pools: &[RoadwarriorPool], node: &str, prefix: &str) -> Since {
    let mut latest = Since::new();
    for pool in pools {
        let interface = format!(
            "{prefix}{}",
            pool.metadata.name.as_deref().unwrap_or_default()
        );
        let others = pool
            .status
            .iter()
            .flat_map(|status| &status.nodes)
            .filter(|entry| entry.node != node);
        for client in others.flat_map(|entry| &entry.connected) {
            let since = u64::try_from(client.since.0.as_second()).unwrap_or(0);
            let seen = latest
                .entry((interface.clone(), client.public_key.clone()))
                .or_insert(since);
            *seen = (*seen).max(since);
        }
    }
    latest
}

/// The clients of `interface` in `held`, by public key, with their `since`.
pub fn connected(held: &Since, interface: &str) -> Vec<(String, u64)> {
    held.iter()
        .filter(|((held_interface, _), _)| held_interface == interface)
        .map(|((_, public_key), since)| (public_key.clone(), *since))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    const IFACE: &str = "rw-north";

    fn key(public_key: &str) -> (String, String) {
        (IFACE.to_owned(), public_key.to_owned())
    }

    fn since(entries: &[(&str, u64)]) -> Since {
        entries
            .iter()
            .map(|(public_key, time)| (key(public_key), *time))
            .collect()
    }

    fn snapshot(taken_unix: u64, connected: &[(&str, u64)]) -> ReconcileSnapshot {
        ReconcileSnapshot {
            taken_unix,
            connected: connected
                .iter()
                .map(|(public_key, handshake)| (key(public_key), *handshake))
                .collect::<HashMap<_, _>>(),
        }
    }

    #[test]
    fn a_client_first_seen_connected_gets_its_handshake_as_since_and_a_gone_one_loses_it() {
        let now = snapshot(2000, &[("a", 1000), ("b", 1010)]);
        assert_eq!(
            since_values(&Since::new(), &now, &Since::new()),
            since(&[("a", 1000), ("b", 1010)])
        );
        let later = snapshot(2001, &[("b", 1010)]);
        assert_eq!(
            since_values(&since(&[("a", 1000), ("b", 1010)]), &later, &Since::new()),
            since(&[("b", 1010)])
        );
    }

    #[test]
    fn since_is_held_through_a_rekey_with_or_without_an_older_entry_of_another_node() {
        let held = since(&[("a", 1000)]);
        let rekeyed = snapshot(2000, &[("a", 1120)]);
        for elsewhere in [Since::new(), since(&[("a", 900)]), since(&[("a", 1000)])] {
            assert_eq!(
                since_values(&held, &rekeyed, &elsewhere),
                held,
                "{elsewhere:?}"
            );
        }
    }

    #[test]
    fn a_snapshot_from_before_the_loops_first_pass_counts_for_nothing() {
        let held = since(&[("a", 1000)]);
        assert_eq!(
            since_values(&held, &ReconcileSnapshot::default(), &Since::new()),
            held
        );
    }

    #[test]
    fn a_handshake_of_zero_keeps_the_since_held_and_publishes_nothing_without_one() {
        let unread = snapshot(2000, &[("a", 0), ("b", 0)]);
        assert_eq!(
            since_values(&since(&[("a", 1000)]), &unread, &Since::new()),
            since(&[("a", 1000)])
        );
    }

    #[test]
    fn a_client_back_before_the_node_saw_it_leave_raises_since_to_its_handshake() {
        let held = since(&[("a", 1000)]);
        // (the other node's since, this node's last handshake, the since that results)
        for (other, handshake, raised) in [
            (1050, 1100, 1100),
            // Not later than the other's: the loop drops the route, and `since` stays.
            (1050, 1050, 1000),
            (1050, 1040, 1000),
            // Not later than its own.
            (1000, 1100, 1000),
            (900, 1100, 1000),
        ] {
            assert_eq!(
                since_values(
                    &held,
                    &snapshot(2000, &[("a", handshake)]),
                    &since(&[("a", other)])
                ),
                since(&[("a", raised)]),
                "{other} {handshake}"
            );
        }
    }

    #[test]
    fn a_pools_connected_clients_are_those_of_its_interface_in_order_of_key() {
        let held = Since::from([
            (("rw-north".to_owned(), "b".to_owned()), 1010),
            (("rw-north".to_owned(), "a".to_owned()), 1000),
            (("rw-south".to_owned(), "a".to_owned()), 1020),
        ]);
        assert_eq!(
            connected(&held, "rw-north"),
            [("a".to_owned(), 1000), ("b".to_owned(), 1010)]
        );
        assert!(connected(&held, "rw-east").is_empty());
    }

    fn pool(name: &str, nodes: serde_json::Value) -> RoadwarriorPool {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorPool",
            "metadata": {"name": name},
            "spec": {
                "nodes": ["node-a", "node-b"],
                "port": 51820,
                "address": "203.0.113.1/27",
                "endpoint": "node-a.example.com",
                "secretName": name,
            },
            "status": {"nodes": nodes},
        }))
        .unwrap()
    }

    fn entry(node: &str, connected: &[(&str, &str)]) -> serde_json::Value {
        json!({
            "node": node,
            "observedGeneration": 1,
            "clients": 2,
            "connected": connected
                .iter()
                .map(|(public_key, time)| json!({"publicKey": public_key, "since": time}))
                .collect::<Vec<_>>(),
        })
    }

    #[test]
    fn the_other_nodes_entries_give_the_latest_since_of_each_client_and_this_nodes_own_none() {
        let north = pool(
            "north",
            json!([
                entry(
                    "node-a",
                    &[("a", "2026-12-17T10:00:50Z"), ("c", "2026-12-17T10:00:00Z")]
                ),
                entry(
                    "node-b",
                    &[("a", "2026-12-17T10:00:10Z"), ("b", "2026-12-17T10:00:20Z")]
                ),
                entry("node-c", &[("a", "2026-12-17T10:00:30Z")]),
            ]),
        );
        let south = pool(
            "south",
            json!([entry("node-b", &[("a", "2026-12-17T10:01:00Z")])]),
        );
        let at = |time: &str| {
            time.parse::<k8s_openapi::jiff::Timestamp>()
                .unwrap()
                .as_second() as u64
        };
        let elsewhere = elsewhere(&[north, south], "node-a", "rw-");
        assert_eq!(
            elsewhere,
            BTreeMap::from([
                (
                    ("rw-north".to_owned(), "a".to_owned()),
                    at("2026-12-17T10:00:30Z")
                ),
                (
                    ("rw-north".to_owned(), "b".to_owned()),
                    at("2026-12-17T10:00:20Z")
                ),
                (
                    ("rw-south".to_owned(), "a".to_owned()),
                    at("2026-12-17T10:01:00Z")
                ),
            ])
        );
    }
}
