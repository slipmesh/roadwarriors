//! The rendered ACL as the kernel holds it, in network namespaces of the test's own: the node's,
//! with the pool's interface `rw-x`, and a client's across it. Root and the runner's `nft` run it.
#![cfg(target_os = "linux")]

use roadwarriors::acl;
use roadwarriors::crd::{RoadwarriorGroup, RoadwarriorPool};
use serde_json::{Value, json};
use sliplib_net::nft;
use sliplib_net::testing::{ip, own_network_namespace};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

const NFT: &str = "/usr/sbin/nft";
/// How long a probe waits for its echo before it counts as dropped.
const WAIT: Duration = Duration::from_millis(300);

fn pool(name: &str, clients: Value) -> RoadwarriorPool {
    serde_json::from_value(json!({
        "apiVersion": "slipmesh.net/v1alpha1",
        "kind": "RoadwarriorPool",
        "metadata": {"name": name},
        "spec": {
            "nodes": ["node-a"],
            "port": 51820,
            "address": "198.51.100.1/24",
            "endpoint": "node-a.example.com",
            "secretName": name,
            "clients": clients,
        },
    }))
    .unwrap()
}

fn client(name: &str, allowed_ip: &str, groups: &[&str]) -> Value {
    json!({
        "publicKey": format!("{:A<43}=", name.to_uppercase()),
        "name": name,
        "allowedIPs": [allowed_ip],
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

/// What the client's side holds: a socket to probe from and one the node connects to.
struct Client {
    probe: UdpSocket,
    listener: TcpListener,
}

/// The id of the calling thread, whose network namespace `ip link set … netns` takes by it.
fn thread_id() -> String {
    let link = std::fs::read_link("/proc/thread-self").unwrap();
    link.file_name().unwrap().to_str().unwrap().to_owned()
}

/// A client at 198.51.100.2, in a namespace of its own, across `rw-x` at 198.51.100.1. Sockets keep
/// the namespace they were made in, whichever thread uses them.
fn client_across() -> Client {
    let (id_sender, id) = mpsc::channel();
    let (moved_sender, moved) = mpsc::channel();
    let side = std::thread::spawn(move || {
        own_network_namespace();
        id_sender.send(thread_id()).unwrap();
        moved.recv().unwrap();
        ip("addr add 198.51.100.2/24 dev cl");
        ip("link set cl up");
        ip("route add default via 198.51.100.1");
        Client {
            probe: UdpSocket::bind("198.51.100.2:0").unwrap(),
            listener: TcpListener::bind("198.51.100.2:7000").unwrap(),
        }
    });
    ip("link add rw-x type veth peer name cl");
    ip("addr add 198.51.100.1/24 dev rw-x");
    ip("link set rw-x up");
    ip(&format!("link set cl netns {}", id.recv().unwrap()));
    moved_sender.send(()).unwrap();
    side.join().unwrap()
}

/// Answers each datagram to `at` with its own bytes.
fn echo(at: &str) {
    let socket = UdpSocket::bind(at).unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; 64];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).unwrap();
            socket.send_to(&buffer[..length], from).unwrap();
        }
    });
}

/// Whether `to` echoes a datagram the client sends it, the echo coming from `to` itself.
fn answered(probe: &UdpSocket, to: &str) -> bool {
    let to: SocketAddr = to.parse().unwrap();
    probe.set_read_timeout(Some(WAIT)).unwrap();
    probe.send_to(to.to_string().as_bytes(), to).unwrap();
    let mut buffer = [0; 64];
    match probe.recv_from(&mut buffer) {
        Ok((length, from)) => {
            assert_eq!((from, &buffer[..length]), (to, to.to_string().as_bytes()));
            true
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => false,
        Err(e) => panic!("probe of {to}: {e}"),
    }
}

#[tokio::test]
#[ignore = "needs root and nft"]
async fn what_a_client_starts_is_held_to_its_groups_and_the_rest_passes() {
    own_network_namespace();
    ip("link set lo up");
    ip("link add dst type dummy");
    ip("link set dst up");
    for host in 1..=5 {
        ip(&format!("addr add 192.0.2.{host}/32 dev dst"));
    }
    let laptop = client_across();
    for at in [
        "192.0.2.1:4000",
        "192.0.2.1:5000",
        "192.0.2.1:6000",
        "192.0.2.2:4000",
        "192.0.2.3:4000",
        "192.0.2.4:4000",
        "192.0.2.5:4000",
    ] {
        echo(at);
    }
    // kube-proxy's DNAT of a Service address, at its own priority.
    nft::apply(
        Path::new(NFT),
        "table ip service {
            chain prerouting {
                type nat hook prerouting priority dstnat; policy accept;
                ip daddr 203.0.113.10 udp dport 53 dnat to 192.0.2.3:4000
            }
        }\n",
    )
    .await
    .unwrap();

    let rest = group(
        "rest",
        json!([{"action": "allow", "prefix": "192.0.2.5/32"}]),
    );
    // A list that reaches a missing group drops there.
    let lost = pool(
        "north",
        json!([client("laptop", "198.51.100.2/32", &["gone", "rest"])]),
    );
    let table = acl::render(&[&lost], &[&lost], &[&rest], "rw-").table;
    nft::apply(Path::new(NFT), &table).await.unwrap();
    assert!(!answered(&laptop.probe, "192.0.2.5:4000"), "{table}");

    let north = pool(
        "north",
        json!([client("laptop", "198.51.100.2/32", &["staff", "rest"])]),
    );
    let south = pool(
        "south",
        json!([client("server", "192.0.2.2/32", &["servers"])]),
    );
    let staff = group(
        "staff",
        json!([
            {"action": "deny", "prefix": "192.0.2.1/32", "protocol": "udp", "ports": ["5000"]},
            {"action": "allow", "prefix": "192.0.2.1/32", "protocol": "udp", "ports": ["4000-5999"]},
            {"action": "allow", "group": "servers", "protocol": "udp", "ports": ["4000"]},
            {"action": "allow", "prefix": "192.0.2.4/32", "protocol": "tcp"},
            {"action": "allow", "prefix": "203.0.113.10/32", "protocol": "udp", "ports": ["53"]},
        ]),
    );
    let servers = group(
        "servers",
        json!([{"action": "allow", "prefix": "0.0.0.0/0"}]),
    );
    let table = acl::render(
        &[&north],
        &[&north, &south],
        &[&staff, &servers, &rest],
        "rw-",
    )
    .table;
    nft::apply(Path::new(NFT), &table).await.unwrap();

    for (to, passes, why) in [
        ("192.0.2.1:4000", true, "a prefix and a port range"),
        ("192.0.2.1:5000", false, "a deny before the allow"),
        ("192.0.2.1:6000", false, "no rule matches"),
        ("192.0.2.2:4000", true, "a group's client"),
        ("192.0.2.4:4000", false, "a rule of another protocol"),
        ("192.0.2.5:4000", true, "the client's second group"),
        (
            "203.0.113.10:53",
            true,
            "a Service address, before its DNAT",
        ),
        (
            "192.0.2.3:4000",
            false,
            "the Service's backend, which no rule names",
        ),
    ] {
        assert_eq!(answered(&laptop.probe, to), passes, "{to}: {why}\n{table}");
    }

    // A flow it allowed drops once a table denies it.
    let narrowed = pool(
        "north",
        json!([client("laptop", "198.51.100.2/32", &["staff"])]),
    );
    let table = acl::render(
        &[&narrowed],
        &[&narrowed, &south],
        &[&staff, &servers, &rest],
        "rw-",
    )
    .table;
    nft::apply(Path::new(NFT), &table).await.unwrap();
    assert!(!answered(&laptop.probe, "192.0.2.5:4000"), "{table}");

    // A connection from the network: the client's replies come in on `rw-x` and pass.
    let mut from_network =
        TcpStream::connect_timeout(&"198.51.100.2:7000".parse().unwrap(), WAIT).unwrap();
    let (mut accepted, _) = laptop.listener.accept().unwrap();
    accepted.write_all(b"reply").unwrap();
    from_network.set_read_timeout(Some(WAIT)).unwrap();
    let mut reply = [0; 5];
    from_network.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"reply");
}
