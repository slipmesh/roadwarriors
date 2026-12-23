//! The node's ACL as one nftables table, rendered whole from the pools and groups: what a client of
//! a pool on the node starts is held to its groups' rules, in its order, and no match drops it.
//!
//! A group's addresses are its clients' in every pool, whether or not its `RoadwarriorGroup`
//! exists; a group without one has no rules, and a list that reaches it drops there.
//!
//! Sets and chains are named by index, since a group's name can be 253 characters. No set or map
//! carries a `comment`: the `nft` of kube-proxy before Kubernetes 1.36.3 crashes on a full
//! recompute with one.

use crate::check::parsed;
use crate::crd::{Action, GroupRule, Protocol, RoadwarriorGroup, RoadwarriorPool};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use sliplib_net::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const TABLE: &str = "roadwarriors";

/// A group named by a client or a rule that no `RoadwarriorGroup` is.
#[derive(Debug, PartialEq, Eq)]
pub struct GroupMissing {
    pub group: String,
    /// The client, as `client <name> of pool <pool>`, or the group whose rule names it.
    pub by: String,
}

impl GroupMissing {
    /// The reason of the `Ready` condition of a pool whose list reaches it.
    pub const REASON: &str = "GroupMissing";
}

impl fmt::Display for GroupMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "group {}, which {} names, does not exist: create it or name another",
            self.group, self.by
        )
    }
}

/// The table, and each local pool whose lists reach a missing group, with the first it reaches.
#[derive(Debug)]
pub struct Acl {
    pub table: String,
    pub missing: BTreeMap<String, GroupMissing>,
}

/// The table for a node: `local` the pools it runs, `pools` every pool, for the addresses of a
/// group's clients, and `prefix` the agent's interface prefix.
pub fn render(
    local: &[&RoadwarriorPool],
    pools: &[&RoadwarriorPool],
    groups: &[&RoadwarriorGroup],
    prefix: &str,
) -> Acl {
    let defined: BTreeMap<&str, &RoadwarriorGroup> = groups
        .iter()
        .map(|group| (name(&group.metadata), *group))
        .collect();
    let named = pools
        .iter()
        .flat_map(|pool| &pool.spec.clients)
        .flat_map(|client| &client.groups)
        .chain(
            groups
                .iter()
                .flat_map(|group| &group.spec.rules)
                .filter_map(|rule| rule.group.as_ref()),
        )
        .map(String::as_str);
    let names: Vec<&str> = defined
        .keys()
        .copied()
        .chain(named)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let index: BTreeMap<&str, usize> = names.iter().enumerate().map(|(at, n)| (*n, at)).collect();
    let mut missing = BTreeMap::new();

    // Each ordered list of groups in use, by first use, and each client address sent to it.
    let mut lists: Vec<Vec<usize>> = Vec::new();
    let mut sent = Families::<(IpNet, usize)>::default();
    for pool in local {
        let pool_name = name(&pool.metadata);
        for client in &pool.spec.clients {
            for group in &client.groups {
                let found = match defined.get(group.as_str()) {
                    None => Some(GroupMissing {
                        group: group.clone(),
                        by: format!("client {} of pool {pool_name}", client.name),
                    }),
                    Some(defined_group) => defined_group
                        .spec
                        .rules
                        .iter()
                        .filter_map(|rule| rule.group.as_ref())
                        .find(|named| !defined.contains_key(named.as_str()))
                        .map(|named| GroupMissing {
                            group: named.clone(),
                            by: format!("group {group}"),
                        }),
                };
                if let Some(found) = found {
                    missing.entry(pool_name.to_owned()).or_insert(found);
                }
            }
            let list: Vec<usize> = client
                .groups
                .iter()
                .map(|group| index[group.as_str()])
                .collect();
            let at = match lists.iter().position(|held| *held == list) {
                Some(at) => at,
                None => {
                    lists.push(list);
                    lists.len() - 1
                }
            };
            for net in parsed(&client.allowed_ips) {
                sent.of(&net).push((net, at));
            }
        }
    }

    let chained: BTreeSet<usize> = lists.iter().flatten().copied().collect();

    let mut members = vec![Families::<IpNet>::default(); names.len()];
    for pool in pools {
        for client in &pool.spec.clients {
            for group in &client.groups {
                for net in parsed(&client.allowed_ips) {
                    members[index[group.as_str()]].of(&net).push(net);
                }
            }
        }
    }

    let mut out = format!("table inet {TABLE} {{\n");
    for (at, member) in members.iter().enumerate() {
        for (family, nets) in member.both() {
            // Clients of pools on other nodes may overlap, which an interval set refuses unless it
            // merges them.
            let elements: Vec<String> = nets.iter().map(ToString::to_string).collect();
            declare(
                &mut out,
                &format!("set group-{at}-{family}"),
                &[
                    &format!("type {}", address_type(family)),
                    "flags interval",
                    "auto-merge",
                ],
                &elements,
            );
        }
    }
    for (family, entries) in sent.both() {
        let elements: Vec<String> = entries
            .iter()
            .map(|(net, at)| format!("{net} : jump list-{at}"))
            .collect();
        declare(
            &mut out,
            &format!("map lists-{family}"),
            &[
                &format!("type {} : verdict", address_type(family)),
                "flags interval",
            ],
            &elements,
        );
    }
    chain(
        &mut out,
        "prerouting",
        &[
            "type filter hook prerouting priority dstnat - 10; policy accept;".to_owned(),
            format!("iifname != \"{prefix}*\" return"),
            "ct direction reply accept".to_owned(),
            "ct state invalid drop".to_owned(),
            "ip saddr vmap @lists-4".to_owned(),
            "ip6 saddr vmap @lists-6".to_owned(),
            "drop".to_owned(),
        ],
    );
    for &at in &chained {
        let lines: Vec<String> = match defined.get(names[at]) {
            Some(group) => group
                .spec
                .rules
                .iter()
                .flat_map(|rule| statements(rule, &index))
                .collect(),
            None => vec!["drop".to_owned()],
        };
        chain(&mut out, &format!("group-{at}"), &lines);
    }
    for (at, list) in lists.iter().enumerate() {
        let lines: Vec<String> = list
            .iter()
            .map(|group| format!("jump group-{group}"))
            .chain(["drop".to_owned()])
            .collect();
        chain(&mut out, &format!("list-{at}"), &lines);
    }
    out.push_str("}\n");
    Acl {
        table: out,
        missing,
    }
}

/// IPv4 and IPv6 apart, as nftables types them.
#[derive(Debug, Clone)]
struct Families<T> {
    ipv4: Vec<T>,
    ipv6: Vec<T>,
}

impl<T> Default for Families<T> {
    fn default() -> Self {
        Self {
            ipv4: Vec::new(),
            ipv6: Vec::new(),
        }
    }
}

impl<T> Families<T> {
    fn of(&mut self, net: &IpNet) -> &mut Vec<T> {
        match net {
            IpNet::V4(_) => &mut self.ipv4,
            IpNet::V6(_) => &mut self.ipv6,
        }
    }

    fn both(&self) -> [(u8, &[T]); 2] {
        [(4, &self.ipv4), (6, &self.ipv6)]
    }
}

fn address_type(family: u8) -> &'static str {
    if family == 4 {
        "ipv4_addr"
    } else {
        "ipv6_addr"
    }
}

fn name(metadata: &ObjectMeta) -> &str {
    metadata.name.as_deref().unwrap_or_default()
}

/// A set or map, its `elements` left out when it has none: nft refuses an empty list.
fn declare(out: &mut String, head: &str, lines: &[&str], elements: &[String]) {
    out.push_str(&format!("    {head} {{\n"));
    for line in lines {
        out.push_str(&format!("        {line}\n"));
    }
    if !elements.is_empty() {
        out.push_str(&format!(
            "        elements = {{ {} }}\n",
            elements.join(", ")
        ));
    }
    out.push_str("    }\n");
}

fn chain(out: &mut String, name: &str, lines: &[String]) {
    out.push_str(&format!("    chain {name} {{\n"));
    for line in lines {
        out.push_str(&format!("        {line}\n"));
    }
    out.push_str("    }\n");
}

/// A rule as nft statements: one per family a group destination spans.
fn statements(rule: &GroupRule, index: &BTreeMap<&str, usize>) -> Vec<String> {
    let verdict = match rule.action {
        Action::Allow => "accept",
        Action::Deny => "drop",
    };
    let protocol = match (rule.protocol, &rule.ports) {
        (Some(Protocol::Tcp), Some(ports)) => format!(" tcp dport {{ {} }}", ports.join(", ")),
        (Some(Protocol::Udp), Some(ports)) => format!(" udp dport {{ {} }}", ports.join(", ")),
        (Some(Protocol::Tcp), None) => " meta l4proto tcp".to_owned(),
        (Some(Protocol::Udp), None) => " meta l4proto udp".to_owned(),
        (Some(Protocol::Icmp), _) => " meta l4proto icmp".to_owned(),
        (Some(Protocol::Icmpv6), _) => " meta l4proto icmpv6".to_owned(),
        (None, _) => String::new(),
    };
    let destinations = match (&rule.prefix, &rule.group) {
        (Some(prefix), _) => parsed([prefix])
            .into_iter()
            .map(|net| match net {
                IpNet::V4(_) => format!("ip daddr {net}"),
                IpNet::V6(_) => format!("ip6 daddr {net}"),
            })
            .collect(),
        (None, Some(group)) => match index.get(group.as_str()) {
            Some(at) => vec![
                format!("ip daddr @group-{at}-4"),
                format!("ip6 daddr @group-{at}-6"),
            ],
            None => Vec::new(),
        },
        (None, None) => Vec::new(),
    };
    destinations
        .into_iter()
        .map(|destination| format!("{destination}{protocol} {verdict}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn pool(name: &str, clients: Value) -> RoadwarriorPool {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorPool",
            "metadata": {"name": name},
            "spec": {
                "nodes": ["node-a"],
                "port": 51820,
                "address": "203.0.113.1/27",
                "endpoint": "node-a.example.com",
                "secretName": name,
                "clients": clients,
            },
        }))
        .unwrap()
    }

    fn client(name: &str, allowed_ips: &[&str], groups: &[&str]) -> Value {
        json!({
            "publicKey": format!("{:A<43}=", name.to_uppercase()),
            "name": name,
            "allowedIPs": allowed_ips,
            "groups": groups,
        })
    }

    fn group(name: &str, rules: Value) -> RoadwarriorGroup {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorGroup",
            "metadata": {"name": name},
            "spec": {"rules": rules},
        }))
        .unwrap()
    }

    /// The table for one pool on the node, with `groups`.
    fn table(clients: Value, groups: &[RoadwarriorGroup]) -> String {
        let north = pool("north", clients);
        let groups: Vec<&RoadwarriorGroup> = groups.iter().collect();
        render(&[&north], &[&north], &groups, "rw-").table
    }

    /// The body of chain `name`, its lines trimmed.
    fn chain(table: &str, name: &str) -> Vec<String> {
        let start = format!("chain {name} {{");
        let body = table
            .split_once(&start)
            .unwrap_or_else(|| panic!("no chain {name} in {table}"))
            .1;
        body.lines()
            .map(str::trim)
            .take_while(|line| *line != "}")
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn all() -> RoadwarriorGroup {
        group(
            "all",
            json!([
                {"action": "allow", "prefix": "0.0.0.0/0"},
                {"action": "allow", "prefix": "::/0"},
            ]),
        )
    }

    #[test]
    fn what_comes_in_on_the_pools_interfaces_is_held_to_the_clients_lists_and_else_dropped() {
        let table = table(
            json!([client("laptop", &["203.0.113.5/32"], &["all"])]),
            &[all()],
        );
        assert!(table.starts_with("table inet roadwarriors {\n"), "{table}");
        assert_eq!(
            chain(&table, "prerouting"),
            [
                "type filter hook prerouting priority dstnat - 10; policy accept;",
                "iifname != \"rw-*\" return",
                "ct direction reply accept",
                "ct state invalid drop",
                "ip saddr vmap @lists-4",
                "ip6 saddr vmap @lists-6",
                "drop",
            ]
        );
        assert!(!table.contains("comment"), "{table}");
    }

    #[test]
    fn a_client_is_sent_to_its_list_by_each_of_its_addresses() {
        let table = table(
            json!([
                client(
                    "laptop",
                    &["203.0.113.5/32", "2001:db8::5/128"],
                    &["office", "all"]
                ),
                client("phone", &["203.0.113.6/32"], &["office", "all"]),
                client("tablet", &["203.0.113.7/32"], &["all"]),
            ]),
            &[
                all(),
                group(
                    "office",
                    json!([{"action": "deny", "prefix": "192.0.2.0/24"}]),
                ),
            ],
        );
        // Groups by name, lists by first use: all is group-0, office group-1.
        assert!(
            table.contains(
                "map lists-4 {\n        type ipv4_addr : verdict\n        flags interval\n        \
                 elements = { 203.0.113.5/32 : jump list-0, 203.0.113.6/32 : jump list-0, \
                 203.0.113.7/32 : jump list-1 }\n    }"
            ),
            "{table}"
        );
        assert!(
            table.contains(
                "map lists-6 {\n        type ipv6_addr : verdict\n        flags interval\n        \
                 elements = { 2001:db8::5/128 : jump list-0 }\n    }"
            ),
            "{table}"
        );
        assert_eq!(
            chain(&table, "list-0"),
            ["jump group-1", "jump group-0", "drop"]
        );
        assert_eq!(chain(&table, "list-1"), ["jump group-0", "drop"]);
        assert!(!table.contains("chain list-2"), "{table}");
    }

    #[test]
    fn a_group_holds_its_rules_in_order_each_kind_as_nft_reads_it() {
        let table = table(
            json!([client("laptop", &["203.0.113.5/32"], &["office"])]),
            &[
                group(
                    "office",
                    json!([
                        {"action": "allow", "prefix": "192.0.2.53/32", "protocol": "udp", "ports": ["53"]},
                        {"action": "allow", "prefix": "2001:db8::/32", "protocol": "tcp", "ports": ["22", "8000-8100"]},
                        {"action": "deny", "prefix": "192.0.2.0/24"},
                        {"action": "allow", "prefix": "198.51.100.0/24", "protocol": "icmp"},
                        {"action": "allow", "prefix": "::/0", "protocol": "icmpv6"},
                        {"action": "allow", "prefix": "192.0.2.123/32", "protocol": "udp"},
                        {"action": "allow", "group": "staff", "protocol": "tcp"},
                    ]),
                ),
                group("staff", json!([{"action": "deny", "prefix": "0.0.0.0/0"}])),
            ],
        );
        assert_eq!(
            chain(&table, "group-0"),
            [
                "ip daddr 192.0.2.53/32 udp dport { 53 } accept",
                "ip6 daddr 2001:db8::/32 tcp dport { 22, 8000-8100 } accept",
                "ip daddr 192.0.2.0/24 drop",
                "ip daddr 198.51.100.0/24 meta l4proto icmp accept",
                "ip6 daddr ::/0 meta l4proto icmpv6 accept",
                "ip daddr 192.0.2.123/32 meta l4proto udp accept",
                "ip daddr @group-1-4 meta l4proto tcp accept",
                "ip6 daddr @group-1-6 meta l4proto tcp accept",
            ]
        );
        // staff is a destination only: its addresses, and no chain.
        assert!(!table.contains("chain group-1"), "{table}");
    }

    #[test]
    fn a_groups_addresses_are_its_clients_in_every_pool_and_an_empty_one_lists_none() {
        let north = pool(
            "north",
            json!([
                client(
                    "laptop",
                    &["203.0.113.5/32", "2001:db8::5/128"],
                    &["staff", "office"]
                ),
                client("phone", &["203.0.113.6/32"], &["office"]),
            ]),
        );
        // A pool on another node: its clients are not sent to any list here.
        let south = pool(
            "south",
            json!([client("tablet", &["203.0.113.40/32"], &["staff"])]),
        );
        let office = group("office", json!([{"action": "allow", "group": "staff"}]));
        let staff = group("staff", json!([{"action": "allow", "group": "office"}]));
        let table = render(&[&north], &[&north, &south], &[&office, &staff], "rw-").table;
        for set in [
            "set group-1-4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        \
             elements = { 203.0.113.5/32, 203.0.113.40/32 }\n    }",
            "set group-1-6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n        \
             elements = { 2001:db8::5/128 }\n    }",
            "set group-0-4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        \
             elements = { 203.0.113.5/32, 203.0.113.6/32 }\n    }",
            "set group-0-6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n        \
             elements = { 2001:db8::5/128 }\n    }",
        ] {
            assert!(table.contains(set), "{set} not in {table}");
        }
        assert!(!table.contains("203.0.113.40/32 : jump"), "{table}");

        let empty = table_without_v6();
        assert!(
            empty.contains(
                "map lists-6 {\n        type ipv6_addr : verdict\n        flags interval\n    }"
            ),
            "{empty}"
        );
    }

    fn table_without_v6() -> String {
        table(
            json!([client("laptop", &["203.0.113.5/32"], &["all"])]),
            &[all()],
        )
    }

    #[test]
    fn a_list_reaching_a_missing_group_drops_there_and_its_pool_alone_reports_it() {
        let north = pool(
            "north",
            json!([client("laptop", &["203.0.113.5/32"], &["gone", "all"])]),
        );
        let east = pool(
            "east",
            json!([client("phone", &["203.0.113.6/32"], &["all"])]),
        );
        let acl = render(&[&north, &east], &[&north, &east], &[&all()], "rw-");
        // Groups by name: all is group-0, gone group-1.
        assert_eq!(chain(&acl.table, "group-1"), ["drop"]);
        assert_eq!(
            chain(&acl.table, "list-0"),
            ["jump group-1", "jump group-0", "drop"]
        );
        let missing = GroupMissing {
            group: "gone".to_owned(),
            by: "client laptop of pool north".to_owned(),
        };
        let text = missing.to_string();
        assert!(
            text.contains("gone") && text.contains("client laptop of pool north"),
            "{text}"
        );
        assert_eq!(acl.missing, BTreeMap::from([("north".to_owned(), missing)]));
    }

    #[test]
    fn a_deny_of_a_group_without_its_resource_still_holds_its_clients() {
        let north = pool(
            "north",
            json!([client("laptop", &["203.0.113.5/32"], &["office"])]),
        );
        let south = pool(
            "south",
            json!([client("server", &["192.0.2.10/32"], &["servers"])]),
        );
        let office = group(
            "office",
            json!([
                {"action": "deny", "group": "servers"},
                {"action": "allow", "prefix": "0.0.0.0/0"},
            ]),
        );
        let acl = render(&[&north], &[&north, &south], &[&office], "rw-");
        // office is group-0, servers group-1.
        assert!(
            acl.table.contains(
                "set group-1-4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        \
                 elements = { 192.0.2.10/32 }\n    }"
            ),
            "{}",
            acl.table
        );
        assert_eq!(
            chain(&acl.table, "group-0"),
            [
                "ip daddr @group-1-4 drop",
                "ip6 daddr @group-1-6 drop",
                "ip daddr 0.0.0.0/0 accept",
            ]
        );
        assert_eq!(
            acl.missing,
            BTreeMap::from([(
                "north".to_owned(),
                GroupMissing {
                    group: "servers".to_owned(),
                    by: "group office".to_owned(),
                }
            )])
        );
    }
}
