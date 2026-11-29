//! What the agent refuses before it runs a pool on its node, each refusal with the reason its status
//! carries: a pool network or a client address over the node's own networks or another pool's, an
//! interface name the kernel cannot take, and client addresses that overlap, which the ACL's source
//! map cannot hold.

use crate::crd::RoadwarriorPool;
use sliplib_net::IpNet;
use std::fmt;
use std::net::IpAddr;

/// What the kernel takes of an interface name: `IFNAMSIZ` is 16 with the NUL.
const MAX_INTERFACE_NAME: usize = 15;

/// The node's own networks, which no pool may reach into.
#[derive(Debug, Default, PartialEq)]
pub struct NodeNetworks {
    pub internal_ips: Vec<IpAddr>,
    pub pod_cidrs: Vec<IpNet>,
    pub service_cidrs: Vec<IpNet>,
}

/// What a pool's network or a client's address may not reach into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    InternalIp,
    PodCidr,
    ServiceCidr,
    /// A network of another pool the node runs.
    Pool(String),
}

impl fmt::Display for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InternalIp => f.write_str("the node's InternalIP"),
            Self::PodCidr => f.write_str("the node's podCIDR"),
            Self::ServiceCidr => f.write_str("the node's ServiceCIDR"),
            Self::Pool(pool) => write!(f, "pool {pool}'s network"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `address` is the pool's network, or `client`'s address where one is named.
    Overlap {
        address: IpNet,
        held: Held,
        with: IpNet,
        client: Option<String>,
    },
    /// A client address that spans its own pool's network `with`.
    SpansPool {
        client: String,
        address: IpNet,
        with: IpNet,
    },
    NameTooLong {
        interface: String,
    },
    /// Another pool the node runs listens on the same port.
    PortTaken {
        port: u16,
        other_pool: String,
    },
    ClientsOverlap {
        client: String,
        allowed_ip: IpNet,
        other_pool: String,
        other_client: String,
        other_allowed_ip: IpNet,
    },
}

impl Refusal {
    /// The reason of the pool's `Ready` condition.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Overlap { .. } | Self::SpansPool { .. } => "Overlap",
            Self::NameTooLong { .. } => "NameTooLong",
            Self::PortTaken { .. } => "PortTaken",
            Self::ClientsOverlap { .. } => "ClientsOverlap",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overlap {
                address,
                held,
                with,
                client: None,
            } => write!(
                f,
                "the pool's network {address} overlaps {held} {with}: give the pool another"
            ),
            Self::Overlap {
                address,
                held,
                with,
                client: Some(client),
            } => write!(
                f,
                "client {client}'s {address} overlaps {held} {with}: a route to it would take \
                 that traffic; give the client another"
            ),
            Self::SpansPool {
                client,
                address,
                with,
            } => write!(
                f,
                "client {client}'s {address} spans its pool's network {with}: its route would \
                 replace the pool's own; give the client another"
            ),
            Self::PortTaken { port, other_pool } => write!(
                f,
                "port {port} is pool {other_pool}'s too on this node: give one of them another"
            ),
            Self::NameTooLong { interface } => write!(
                f,
                "interface {interface} would be {} bytes, and the kernel takes {MAX_INTERFACE_NAME}: \
                 shorten the pool's name",
                interface.len()
            ),
            Self::ClientsOverlap {
                client,
                allowed_ip,
                other_pool,
                other_client,
                other_allowed_ip,
            } => write!(
                f,
                "client {client}'s {allowed_ip} overlaps {other_allowed_ip} of client \
                 {other_client} in pool {other_pool}: the ACL cannot tell them apart; give one of \
                 them another address"
            ),
        }
    }
}

/// The pool's interface name on the node, once nothing refuses the pool there. `others` are the
/// other pools the node runs.
pub fn check(
    pool: &RoadwarriorPool,
    prefix: &str,
    node: &NodeNetworks,
    others: &[&RoadwarriorPool],
) -> Result<String, Refusal> {
    let interface = format!("{prefix}{}", name(pool));
    if interface.len() > MAX_INTERFACE_NAME {
        return Err(Refusal::NameTooLong { interface });
    }
    clear(pool, node, others)?;
    clients_apart(pool, others)?;
    if let Some(other) = others
        .iter()
        .find(|other| other.spec.port == pool.spec.port)
    {
        return Err(Refusal::PortTaken {
            port: pool.spec.port,
            other_pool: name(other).to_owned(),
        });
    }
    Ok(interface)
}

fn name(pool: &RoadwarriorPool) -> &str {
    pool.metadata.name.as_deref().unwrap_or_default()
}

/// Each address the API server let through is a CIDR; one that does not parse is left out, so it
/// overlaps and matches nothing.
pub(crate) fn parsed(cidrs: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<IpNet> {
    cidrs
        .into_iter()
        .filter_map(|cidr| sliplib_net::parse(cidr.as_ref()).ok())
        .collect()
}

fn overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// The pool's networks and every client address, which become routes through its interface: clear
/// of the node's networks and of the other pools'. A client may sit inside its own pool's network,
/// but not span it, or its route would replace the pool's connected one.
fn clear(
    pool: &RoadwarriorPool,
    node: &NodeNetworks,
    others: &[&RoadwarriorPool],
) -> Result<(), Refusal> {
    let own = networks(pool);
    let internal_ips = node.internal_ips.iter().map(|ip| IpNet::from(*ip));
    let held: Vec<_> = internal_ips
        .map(|net| (Held::InternalIp, net))
        .chain(node.pod_cidrs.iter().map(|net| (Held::PodCidr, *net)))
        .chain(
            node.service_cidrs
                .iter()
                .map(|net| (Held::ServiceCidr, *net)),
        )
        .chain(others.iter().flat_map(|other| {
            let held = Held::Pool(name(other).to_owned());
            networks(other)
                .into_iter()
                .map(move |net| (held.clone(), net))
        }))
        .collect();
    let refused = |address: IpNet, held: &Held, with: IpNet, client: Option<&str>| {
        Err(Refusal::Overlap {
            address,
            held: held.clone(),
            with,
            client: client.map(str::to_owned),
        })
    };
    for &address in &own {
        if let Some((kind, with)) = held.iter().find(|(_, with)| overlap(&address, with)) {
            return refused(address, kind, *with, None);
        }
    }
    for (_, client, address) in allowed_ips(pool) {
        if let Some(with) = own.iter().find(|with| address.contains(*with)) {
            return Err(Refusal::SpansPool {
                client: client.to_owned(),
                address,
                with: *with,
            });
        }
        if let Some((kind, with)) = held.iter().find(|(_, with)| overlap(&address, with)) {
            return refused(address, kind, *with, Some(client));
        }
    }
    Ok(())
}

fn networks(pool: &RoadwarriorPool) -> Vec<IpNet> {
    parsed(pool.spec.address6.iter().chain([&pool.spec.address]))
}

/// Every client address of the pool, with its pool and client.
fn allowed_ips(pool: &RoadwarriorPool) -> impl Iterator<Item = (&str, &str, IpNet)> {
    pool.spec.clients.iter().flat_map(move |client| {
        parsed(&client.allowed_ips)
            .into_iter()
            .map(move |net| (name(pool), client.name.as_str(), net))
    })
}

fn clients_apart(pool: &RoadwarriorPool, others: &[&RoadwarriorPool]) -> Result<(), Refusal> {
    let own: Vec<_> = allowed_ips(pool).collect();
    let all: Vec<_> = own
        .iter()
        .copied()
        .chain(others.iter().flat_map(|other| allowed_ips(other)))
        .collect();
    for (index, (_, client, allowed_ip)) in own.iter().enumerate() {
        let mut later = all.iter().skip(index + 1);
        if let Some((other_pool, other_client, other_allowed_ip)) =
            later.find(|(_, _, net)| overlap(allowed_ip, net))
        {
            return Err(Refusal::ClientsOverlap {
                client: (*client).to_owned(),
                allowed_ip: *allowed_ip,
                other_pool: (*other_pool).to_owned(),
                other_client: (*other_client).to_owned(),
                other_allowed_ip: *other_allowed_ip,
            });
        }
    }
    Ok(())
}

/// The agent's prefix and the mesh's: the GC of each owner deletes an interface of its prefix that
/// it does not run, so neither prefix may start with the other.
pub fn prefixes_apart(own: &str, mesh: &str) -> Result<(), String> {
    if own.starts_with(mesh) || mesh.starts_with(own) {
        return Err(format!(
            "the interface prefix {own:?} and the mesh's {mesh:?} start alike, so each owner's \
             GC would delete the other's interfaces: give the agent a prefix of its own"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pool(name: &str, clients: serde_json::Value) -> RoadwarriorPool {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorPool",
            "metadata": {"name": name},
            "spec": {
                "nodes": ["node-a"],
                // A port of its own: two local pools on one would clash.
                "port": if name == "north" { 51820 } else { 51821 },
                "address": "203.0.113.1/27",
                "address6": "2001:db8:0:1::1/64",
                "endpoint": "node-a.example.com",
                "secretName": name,
                "clients": clients,
            },
        }))
        .unwrap()
    }

    fn client(name: &str, allowed_ips: &[&str]) -> serde_json::Value {
        json!({
            "publicKey": format!("{:A<43}=", name.to_uppercase()),
            "name": name,
            "allowedIPs": allowed_ips,
            "groups": ["all"],
        })
    }

    fn north() -> RoadwarriorPool {
        pool(
            "north",
            json!([
                client("laptop", &["203.0.113.5/32", "2001:db8:0:1::5/128"]),
                client("phone", &["203.0.113.6/32"]),
            ]),
        )
    }

    fn node() -> NodeNetworks {
        NodeNetworks {
            internal_ips: vec![
                "192.0.2.10".parse().unwrap(),
                "2001:db8::10".parse().unwrap(),
            ],
            pod_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
            service_cidrs: vec![
                "198.18.0.0/16".parse().unwrap(),
                "2001:db8:1::/108".parse().unwrap(),
            ],
        }
    }

    fn net(cidr: &str) -> IpNet {
        cidr.parse().unwrap()
    }

    /// Pool `name` at networks of its own.
    fn pool_at(
        name: &str,
        address: &str,
        address6: &str,
        clients: serde_json::Value,
    ) -> RoadwarriorPool {
        let mut pool = pool(name, clients);
        pool.spec.address = address.to_owned();
        pool.spec.address6 = Some(address6.to_owned());
        pool
    }

    fn south() -> RoadwarriorPool {
        pool_at(
            "south",
            "203.0.113.65/27",
            "2001:db8:0:2::1/64",
            json!([client("tablet", &["203.0.113.70/32"])]),
        )
    }

    #[test]
    fn a_pool_on_another_local_pools_port_is_refused() {
        let mut south = south();
        south.spec.port = 51820;
        let refusal = check(&north(), "rw-", &node(), &[&south]).unwrap_err();
        assert_eq!(
            refusal,
            Refusal::PortTaken {
                port: 51820,
                other_pool: "south".to_owned()
            }
        );
        assert_eq!(refusal.reason(), "PortTaken");
        let text = refusal.to_string();
        assert!(text.contains("51820") && text.contains("south"), "{text}");
    }

    #[test]
    fn a_pool_clear_of_the_node_and_the_other_pools_runs_on_its_interface() {
        // A client may route a subnet behind it, outside its pool's network.
        let north = pool(
            "north",
            json!([client("laptop", &["203.0.113.5/32", "192.0.2.128/25"])]),
        );
        assert_eq!(
            check(&north, "rw-", &node(), &[&south()]),
            Ok("rw-north".to_owned())
        );
    }

    // Each pool's connected route through its own interface would fight the other's.
    #[test]
    fn a_pool_network_over_another_pools_on_the_node_is_refused() {
        for (address, address6, refused, with) in [
            (
                "203.0.113.1/27",
                "2001:db8:0:2::1/64",
                "203.0.113.1/27",
                "203.0.113.1/27",
            ),
            (
                "203.0.113.65/27",
                "2001:db8:0:1::1/64",
                "2001:db8:0:1::1/64",
                "2001:db8:0:1::1/64",
            ),
        ] {
            let south = pool_at("south", address, address6, json!([]));
            assert_eq!(
                check(&north(), "rw-", &node(), &[&south]),
                Err(Refusal::Overlap {
                    address: net(refused),
                    held: Held::Pool("south".to_owned()),
                    with: net(with),
                    client: None,
                })
            );
        }
    }

    // The route to it would replace a pool's connected route in main, and a stale handshake would
    // delete it; a client inside its own pool's network is the common case.
    #[test]
    fn a_client_route_over_a_pools_network_is_refused() {
        let spans = |address: &str, with: &str| Refusal::SpansPool {
            client: "laptop".to_owned(),
            address: net(address),
            with: net(with),
        };
        let into_south = |address: &str| Refusal::Overlap {
            address: net(address),
            held: Held::Pool("south".to_owned()),
            with: net("203.0.113.65/27"),
            client: Some("laptop".to_owned()),
        };
        for (allowed_ip, refused) in [
            ("203.0.113.0/27", spans("203.0.113.0/27", "203.0.113.1/27")),
            ("203.0.113.0/24", spans("203.0.113.0/24", "203.0.113.1/27")),
            (
                "2001:db8:0:1::/64",
                spans("2001:db8:0:1::/64", "2001:db8:0:1::1/64"),
            ),
            ("203.0.113.70/32", into_south("203.0.113.70/32")),
            ("203.0.113.64/26", into_south("203.0.113.64/26")),
        ] {
            let north = pool("north", json!([client("laptop", &[allowed_ip])]));
            let refusal = check(&north, "rw-", &node(), &[&south()]).unwrap_err();
            assert_eq!(refusal, refused, "{allowed_ip}");
            assert_eq!(refusal.reason(), "Overlap");
        }
    }

    #[test]
    fn a_pool_network_over_one_of_the_nodes_is_refused() {
        let overlap = |address: &str, held: Held, with: &str| Refusal::Overlap {
            address: net(address),
            held,
            with: net(with),
            client: None,
        };
        for (internal, pods, services, refused) in [
            // The pool's network, not its address, holds the node's.
            (
                "203.0.113.20",
                "198.51.100.0/24",
                "198.18.0.0/16",
                overlap("203.0.113.1/27", Held::InternalIp, "203.0.113.20/32"),
            ),
            (
                "192.0.2.10",
                "203.0.113.0/24",
                "198.18.0.0/16",
                overlap("203.0.113.1/27", Held::PodCidr, "203.0.113.0/24"),
            ),
            (
                "192.0.2.10",
                "198.51.100.0/24",
                "203.0.113.16/28",
                overlap("203.0.113.1/27", Held::ServiceCidr, "203.0.113.16/28"),
            ),
            (
                "2001:db8:0:1::20",
                "198.51.100.0/24",
                "198.18.0.0/16",
                overlap(
                    "2001:db8:0:1::1/64",
                    Held::InternalIp,
                    "2001:db8:0:1::20/128",
                ),
            ),
        ] {
            let node = NodeNetworks {
                internal_ips: vec![internal.parse().unwrap()],
                pod_cidrs: vec![net(pods)],
                service_cidrs: vec![net(services)],
            };
            let refusal = check(&north(), "rw-", &node, &[]).unwrap_err();
            assert_eq!(refusal, refused);
            assert_eq!(refusal.reason(), "Overlap");
        }
    }

    // A route to it through the pool's interface would take the node's own traffic, and BIRD
    // would announce it over the mesh.
    #[test]
    fn a_client_address_over_one_of_the_nodes_networks_is_refused() {
        for (allowed_ip, node_network, with) in [
            ("192.0.2.10/32", Held::InternalIp, "192.0.2.10/32"),
            ("198.51.100.128/25", Held::PodCidr, "198.51.100.0/24"),
            ("198.18.0.0/15", Held::ServiceCidr, "198.18.0.0/16"),
        ] {
            let pool = pool("north", json!([client("laptop", &[allowed_ip])]));
            let refusal = check(&pool, "rw-", &node(), &[]).unwrap_err();
            assert_eq!(
                refusal,
                Refusal::Overlap {
                    address: net(allowed_ip),
                    held: node_network,
                    with: net(with),
                    client: Some("laptop".to_owned()),
                }
            );
            assert_eq!(refusal.reason(), "Overlap");
        }
    }

    #[test]
    fn an_interface_name_fills_the_kernels_15_bytes_and_one_more_is_refused() {
        let fits = pool("abcdefghijkl", json!([]));
        assert_eq!(
            check(&fits, "rw-", &node(), &[]),
            Ok("rw-abcdefghijkl".to_owned())
        );
        let long = pool("abcdefghijklm", json!([]));
        let refusal = check(&long, "rw-", &node(), &[]).unwrap_err();
        assert_eq!(
            refusal,
            Refusal::NameTooLong {
                interface: "rw-abcdefghijklm".to_owned()
            }
        );
        assert_eq!(refusal.reason(), "NameTooLong");
    }

    #[test]
    fn client_addresses_that_overlap_on_the_node_are_refused() {
        let refused = |client: &str, allowed_ip: &str, other_pool: &str, other: (&str, &str)| {
            Refusal::ClientsOverlap {
                client: client.to_owned(),
                allowed_ip: net(allowed_ip),
                other_pool: other_pool.to_owned(),
                other_client: other.0.to_owned(),
                other_allowed_ip: net(other.1),
            }
        };
        let laptop = client("laptop", &["203.0.113.0/28"]);
        for (clients, others, overlap) in [
            // Two clients of the pool.
            (
                json!([laptop, client("phone", &["203.0.113.6/32"])]),
                vec![],
                refused(
                    "laptop",
                    "203.0.113.0/28",
                    "north",
                    ("phone", "203.0.113.6/32"),
                ),
            ),
            // A client with itself.
            (
                json!([client("laptop", &["203.0.113.0/28", "203.0.113.5/32"])]),
                vec![],
                refused(
                    "laptop",
                    "203.0.113.0/28",
                    "north",
                    ("laptop", "203.0.113.5/32"),
                ),
            ),
            // A client of another pool on the node.
            (
                json!([laptop]),
                vec![pool_at(
                    "south",
                    "203.0.113.65/27",
                    "2001:db8:0:2::1/64",
                    json!([client("tablet", &["203.0.113.8/29"])]),
                )],
                refused(
                    "laptop",
                    "203.0.113.0/28",
                    "south",
                    ("tablet", "203.0.113.8/29"),
                ),
            ),
        ] {
            let others: Vec<&RoadwarriorPool> = others.iter().collect();
            let refusal = check(&pool("north", clients), "rw-", &node(), &others).unwrap_err();
            assert_eq!(refusal, overlap);
            assert_eq!(refusal.reason(), "ClientsOverlap");
        }
    }

    // What the status tells someone to change, whatever the wording.
    #[test]
    fn a_refusal_names_what_it_refuses() {
        let overlap = Refusal::Overlap {
            address: net("203.0.113.1/27"),
            held: Held::InternalIp,
            with: net("203.0.113.20/32"),
            client: None,
        };
        let pools = Refusal::Overlap {
            address: net("203.0.113.64/26"),
            held: Held::Pool("south".to_owned()),
            with: net("203.0.113.65/27"),
            client: Some("laptop".to_owned()),
        };
        let spans = Refusal::SpansPool {
            client: "laptop".to_owned(),
            address: net("203.0.113.0/24"),
            with: net("203.0.113.1/27"),
        };
        let client_overlap = Refusal::Overlap {
            address: net("198.18.0.0/15"),
            held: Held::ServiceCidr,
            with: net("198.18.0.0/16"),
            client: Some("laptop".to_owned()),
        };
        let long = Refusal::NameTooLong {
            interface: "rw-abcdefghijklm".to_owned(),
        };
        let clients = Refusal::ClientsOverlap {
            client: "laptop".to_owned(),
            allowed_ip: net("203.0.113.0/28"),
            other_pool: "south".to_owned(),
            other_client: "tablet".to_owned(),
            other_allowed_ip: net("203.0.113.8/29"),
        };
        for (refusal, named) in [
            (
                overlap,
                &["203.0.113.1/27", "InternalIP", "203.0.113.20/32"][..],
            ),
            (
                pools,
                &["laptop", "203.0.113.64/26", "south", "203.0.113.65/27"][..],
            ),
            (spans, &["laptop", "203.0.113.0/24", "203.0.113.1/27"][..]),
            (
                client_overlap,
                &["laptop", "198.18.0.0/15", "ServiceCIDR", "198.18.0.0/16"][..],
            ),
            (long, &["rw-abcdefghijklm", "15"][..]),
            (
                clients,
                &[
                    "laptop",
                    "203.0.113.0/28",
                    "south",
                    "tablet",
                    "203.0.113.8/29",
                ][..],
            ),
        ] {
            let text = refusal.to_string();
            for name in named {
                assert!(text.contains(name), "{name:?} not in {text}");
            }
        }
    }

    #[test]
    fn neither_prefix_may_start_with_the_other() {
        assert_eq!(prefixes_apart("rw-", "mesh-"), Ok(()));
        for (own, mesh) in [("rw-", "rw-"), ("m", "mesh-"), ("mesh-rw-", "mesh-")] {
            let refused = prefixes_apart(own, mesh).unwrap_err();
            assert!(refused.contains(own) && refused.contains(mesh), "{refused}");
        }
    }
}
