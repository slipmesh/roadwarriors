//! The custom resources: a `RoadwarriorPool`, one AmneziaWG interface on the nodes it names with
//! its clients, and a `RoadwarriorGroup`, the ordered rules a client of the group is held to. Every
//! rule is CEL, so the API server and the tests check the same text.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kube::{CustomResource, KubeSchema};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// Every list and string is bounded: the API server sizes a CEL rule's cost from the bounds, and
// refuses the CRD without them.
const MAX_NODES: u32 = 100;
/// Two rules cost in proportion to it, one to its square, and the API server refuses a rule whose
/// estimate times its list's bound passes 10^7: 256, a /24's worth of clients, keeps both under it.
const MAX_CLIENTS: u32 = 256;
const MAX_DNS: u32 = 8;
const MAX_ALLOWED_IPS: u32 = 16;
const MAX_CLIENT_GROUPS: u32 = 16;
const MAX_RULES: u32 = 256;
const MAX_PORTS: u32 = 64;
const MAX_NAME: u32 = 253;
const MAX_CIDR: u32 = 49;
const MAX_IP: u32 = 45;

/// Read strictly: a new field reaches the agents before any CR carries it.
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq)]
#[kube(
    doc = "One AmneziaWG interface on the nodes it names, and the clients that dial it",
    group = "slipmesh.net",
    version = "v1alpha1",
    kind = "RoadwarriorPool",
    plural = "roadwarriorpools",
    cel,
    derive = "PartialEq",
    status = "PoolStatus",
    printcolumn = r#"{"name": "Nodes", "type": "string", "jsonPath": ".spec.nodes"}"#,
    printcolumn = r#"{"name": "Port", "type": "integer", "jsonPath": ".spec.port"}"#,
    printcolumn = r#"{"name": "Address", "type": "string", "jsonPath": ".spec.address"}"#,
    printcolumn = r#"{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"}"#
)]
#[x_kube(validation = "size(self.nodes) > 0")]
#[x_kube(validation = "self.port >= 1")]
#[x_kube(validation = "isCIDR(self.address) && cidr(self.address).ip().family() == 4")]
#[x_kube(
    validation = "!has(self.address6) || (isCIDR(self.address6) && cidr(self.address6).ip().family() == 6)"
)]
#[x_kube(validation = "size(self.endpoint) > 0")]
#[x_kube(validation = "size(self.secretName) > 0")]
#[x_kube(validation = "!has(self.dns) || (size(self.dns) > 0 && self.dns.all(d, isIP(d)))")]
#[x_kube(
    validation = Rule::new("!has(self.clients) || self.clients.all(c, self.clients.exists_one(d, d.name == c.name))")
        .message("every client of a pool needs a name no other client of it has")
)]
#[cfg_attr(test, x_kube(cel))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PoolSpec {
    /// The nodes that run the pool, by their Kubernetes `Node` names, each on an interface of its
    /// own under the same address.
    #[schemars(length(max = MAX_NODES), inner(length(max = MAX_NAME)))]
    #[schemars(extend("x-kubernetes-list-type" = "set"))]
    pub nodes: Vec<String>,
    /// The UDP port the interface listens on.
    pub port: u16,
    /// The node's IPv4 address in the pool, with the pool's prefix length.
    #[schemars(length(max = MAX_CIDR))]
    pub address: String,
    /// The node's IPv6 address in the pool, with the pool's prefix length.
    #[schemars(with = "String", length(max = MAX_CIDR))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    /// The host or address client configs dial, at `port`.
    #[schemars(length(max = MAX_NAME))]
    pub endpoint: String,
    /// The `DNS =` of client configs; none when left out.
    #[schemars(with = "Vec<String>", length(max = MAX_DNS), inner(length(max = MAX_IP)))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<String>>,
    /// The Secret in the agent's namespace that holds the pool's private key and, unless the pool is
    /// plain WireGuard, its obfuscation.
    #[schemars(length(max = MAX_NAME))]
    pub secret_name: String,
    #[schemars(length(max = MAX_CLIENTS))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["publicKey"]))]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<Client>,
}

#[derive(KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[x_kube(
    validation = Rule::new("self.publicKey.matches('^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$')")
        .message("publicKey must be a WireGuard public key: 32 bytes in base64, 44 characters")
)]
#[x_kube(validation = "size(self.name) > 0")]
#[x_kube(
    validation = "size(self.allowedIPs) > 0 && self.allowedIPs.all(p, isCIDR(p) && cidr(p).prefixLength() > 0 && cidr(p) == cidr(p).masked())"
)]
#[x_kube(
    validation = Rule::new("size(self.groups) > 0 && self.groups.all(g, size(g) > 0 && self.groups.exists_one(h, h == g))")
        .message("groups needs at least one group, each named and none twice")
)]
#[cfg_attr(test, x_kube(cel))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Client {
    /// The client's WireGuard public key, base64.
    #[schemars(length(max = 44))]
    pub public_key: String,
    #[schemars(length(max = 63))]
    pub name: String,
    /// The client's addresses: what it may send from, and what is routed to it.
    #[schemars(length(max = MAX_ALLOWED_IPS), inner(length(max = MAX_CIDR)))]
    #[serde(rename = "allowedIPs")]
    pub allowed_ips: Vec<String>,
    /// The `RoadwarriorGroup`s whose rules the client is held to, tried in this order.
    #[schemars(length(max = MAX_CLIENT_GROUPS), inner(length(max = MAX_NAME)))]
    pub groups: Vec<String>,
}

/// Each node's account, written by that node alone through server-side apply.
#[derive(KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct PoolStatus {
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["node"]))]
    #[schemars(length(max = MAX_NODES))]
    #[serde(default)]
    pub nodes: Vec<NodeStatus>,
}

#[derive(KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    #[schemars(length(max = MAX_NAME))]
    pub node: String,
    pub observed_generation: i64,
    /// The pool's interface on the node; left out while the pool is refused.
    #[schemars(with = "String", length(max = 15))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The clients configured on it.
    pub clients: u32,
    /// The clients connected to it, each since the handshake at which the node saw it connect, or
    /// come back from another node. The other nodes of the pool drop their routes to a client
    /// that connected later than their own last handshake with it.
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["publicKey"]))]
    #[schemars(length(max = MAX_CLIENTS))]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connected: Vec<ConnectedClient>,
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["type"]))]
    #[schemars(length(max = 8))]
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// One client connected to a node.
#[derive(KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedClient {
    /// The client's WireGuard public key, base64.
    #[schemars(length(max = 44))]
    pub public_key: String,
    pub since: Time,
}

/// Read strictly, as a pool is.
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq)]
#[kube(
    doc = "The ordered rules for what a client of the group may start: the first match decides",
    group = "slipmesh.net",
    version = "v1alpha1",
    kind = "RoadwarriorGroup",
    plural = "roadwarriorgroups",
    printcolumn = r#"{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"}"#
)]
#[x_kube(validation = "size(self.rules) > 0")]
#[cfg_attr(test, x_kube(cel))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupSpec {
    #[schemars(length(max = MAX_RULES))]
    pub rules: Vec<GroupRule>,
}

/// One destination, a network or another group's clients, with an optional protocol and ports.
#[derive(KubeSchema, Serialize, Deserialize, Debug, Clone, PartialEq)]
#[x_kube(validation = "[has(self.prefix), has(self.group)].filter(x, x).size() == 1")]
#[x_kube(validation = "!has(self.prefix) || isCIDR(self.prefix)")]
#[x_kube(validation = "!has(self.group) || size(self.group) > 0")]
#[x_kube(
    validation = "!has(self.ports) || (has(self.protocol) && (self.protocol == 'tcp' || self.protocol == 'udp'))"
)]
#[x_kube(
    validation = "!has(self.ports) || (size(self.ports) > 0 && self.ports.all(p, p.matches('^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$') && p.split('-').all(n, int(n) <= 65535) && int(p.split('-')[0]) <= int(p.split('-')[size(p.split('-')) - 1])))"
)]
#[cfg_attr(test, x_kube(cel))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupRule {
    pub action: Action,
    #[schemars(with = "String", length(max = MAX_CIDR))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Another `RoadwarriorGroup`: the `allowedIPs` of its clients, in every pool.
    #[schemars(with = "String", length(max = MAX_NAME))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Any protocol when left out.
    #[schemars(with = "Protocol")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    /// Destination ports, each `<port>` or `<first>-<last>`; every port when left out.
    #[schemars(with = "Vec<String>", length(max = MAX_PORTS), inner(length(max = 11)))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<String>>,
}

#[derive(JsonSchema, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(JsonSchema, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::CustomResourceExt;
    use serde_json::{Value, json};

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";

    fn accepted(validate: impl Fn(&Value) -> bool, cases: &[(Value, bool)]) {
        for (value, valid) in cases {
            assert_eq!(validate(value), *valid, "{value}");
        }
    }

    fn client(name: &str, public_key: &str) -> Value {
        json!({"publicKey": public_key, "name": name, "allowedIPs": ["203.0.113.5/32"], "groups": ["all"]})
    }

    fn with(mut value: Value, key: &str, field: Value) -> Value {
        value[key] = field;
        value
    }

    fn without(mut value: Value, key: &str) -> Value {
        value.as_object_mut().unwrap().remove(key);
        value
    }

    #[test]
    fn a_client_has_a_key_a_name_its_addresses_and_distinct_groups() {
        let ok = client("laptop", KEY_A);
        accepted(
            |value| Client::validate_cel(value, None).is_ok(),
            &[
                (ok.clone(), true),
                (
                    with(
                        ok.clone(),
                        "allowedIPs",
                        json!(["203.0.113.5/32", "2001:db8::5/128"]),
                    ),
                    true,
                ),
                (with(ok.clone(), "groups", json!(["office", "all"])), true),
                (with(ok.clone(), "publicKey", json!(&KEY_A[1..])), false),
                (
                    with(ok.clone(), "publicKey", json!(KEY_A.replace('A', "-"))),
                    false,
                ),
                // The last character carries 4 bits, so only 16 letters end a 32-byte key.
                (
                    with(ok.clone(), "publicKey", json!(KEY_A.replace("A=", "B="))),
                    false,
                ),
                (with(ok.clone(), "name", json!("")), false),
                (with(ok.clone(), "allowedIPs", json!([])), false),
                (
                    with(ok.clone(), "allowedIPs", json!(["203.0.113.0/28"])),
                    true,
                ),
                // A route through the pool's interface for every destination.
                (with(ok.clone(), "allowedIPs", json!(["0.0.0.0/0"])), false),
                (with(ok.clone(), "allowedIPs", json!(["::/0"])), false),
                // The kernel refuses a route with host bits set.
                (
                    with(ok.clone(), "allowedIPs", json!(["203.0.113.5/28"])),
                    false,
                ),
                (
                    with(ok.clone(), "allowedIPs", json!(["2001:db8::5/64"])),
                    false,
                ),
                (
                    with(ok.clone(), "allowedIPs", json!(["203.0.113.5"])),
                    false,
                ),
                (with(ok.clone(), "groups", json!([])), false),
                (with(ok.clone(), "groups", json!([""])), false),
                (with(ok, "groups", json!(["all", "office", "all"])), false),
            ],
        );
    }

    fn pool() -> Value {
        json!({
            "nodes": ["node-a"],
            "port": 51820,
            "address": "203.0.113.1/27",
            "endpoint": "node-a.example.com",
            "secretName": "north",
            "clients": [client("laptop", KEY_A), client("phone", KEY_B)],
        })
    }

    #[test]
    fn a_pool_names_a_node_a_port_its_addresses_an_endpoint_a_secret_and_distinct_clients() {
        accepted(
            |value| PoolSpec::validate_cel(value, None).is_ok(),
            &[
                (pool(), true),
                (with(pool(), "address6", json!("2001:db8::1/64")), true),
                (
                    with(pool(), "dns", json!(["203.0.113.53", "2001:db8::53"])),
                    true,
                ),
                (with(pool(), "clients", json!([])), true),
                // As serde writes a pool whose last client went.
                (without(pool(), "clients"), true),
                (with(pool(), "nodes", json!([])), false),
                (with(pool(), "port", json!(0)), false),
                (with(pool(), "address", json!("203.0.113.1")), false),
                (with(pool(), "address", json!("2001:db8::1/64")), false),
                (with(pool(), "address6", json!("203.0.113.1/27")), false),
                (with(pool(), "address6", json!("2001:db8::1")), false),
                (with(pool(), "endpoint", json!("")), false),
                (with(pool(), "secretName", json!("")), false),
                (with(pool(), "dns", json!([])), false),
                (with(pool(), "dns", json!(["203.0.113.53/32"])), false),
                (
                    with(
                        pool(),
                        "clients",
                        json!([client("laptop", KEY_A), client("laptop", KEY_B)]),
                    ),
                    false,
                ),
            ],
        );
    }

    fn rule(fields: Value) -> Value {
        let mut rule = json!({"action": "allow", "prefix": "192.0.2.0/24"});
        rule.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        rule
    }

    #[test]
    fn a_rule_names_one_destination_and_takes_ports_only_for_tcp_or_udp() {
        accepted(
            |value| GroupRule::validate_cel(value, None).is_ok(),
            &[
                (rule(json!({})), true),
                (json!({"action": "deny", "group": "office"}), true),
                (rule(json!({"prefix": "::/0"})), true),
                (rule(json!({"protocol": "icmp"})), true),
                (
                    rule(json!({"protocol": "tcp", "ports": ["443", "8000-8100"]})),
                    true,
                ),
                (
                    rule(json!({"protocol": "udp", "ports": ["1-65535", "53-53"]})),
                    true,
                ),
                (json!({"action": "allow"}), false),
                (rule(json!({"group": "office"})), false),
                (rule(json!({"prefix": "192.0.2.0/33"})), false),
                (json!({"action": "allow", "group": ""}), false),
                (rule(json!({"ports": ["443"]})), false),
                (rule(json!({"protocol": "icmp", "ports": ["443"]})), false),
                (rule(json!({"protocol": "tcp", "ports": []})), false),
                (rule(json!({"protocol": "tcp", "ports": ["0"]})), false),
                // nft reads a leading zero as octal.
                (rule(json!({"protocol": "tcp", "ports": ["0443"]})), false),
                (
                    rule(json!({"protocol": "tcp", "ports": ["443-0800"]})),
                    false,
                ),
                (rule(json!({"protocol": "tcp", "ports": ["65536"]})), false),
                (
                    rule(json!({"protocol": "tcp", "ports": ["8100-8000"]})),
                    false,
                ),
                (rule(json!({"protocol": "tcp", "ports": ["443-"]})), false),
                (rule(json!({"protocol": "tcp", "ports": ["https"]})), false),
            ],
        );
    }

    #[test]
    fn a_group_has_a_rule() {
        accepted(
            |value| GroupSpec::validate_cel(value, None).is_ok(),
            &[
                (json!({"rules": [rule(json!({}))]}), true),
                (json!({"rules": []}), false),
            ],
        );
    }

    #[test]
    fn the_examples_read_whole_with_a_status_and_pass_every_rule() {
        let mut pool: RoadwarriorPool =
            sliplib_yaml::from_str(include_str!("../docs/example/pool.yaml")).unwrap();
        pool.status = Some(
            serde_json::from_value(json!({"nodes": [{
                "node": "node-a",
                "observedGeneration": 1,
                "interface": "rw-north",
                "clients": 2,
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "reason": "Configured",
                    "message": "",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                }],
            }]}))
            .unwrap(),
        );
        let spec = serde_json::to_value(&pool.spec).unwrap();
        PoolSpec::validate_cel(&spec, None).unwrap();
        for client in spec["clients"].as_array().unwrap() {
            Client::validate_cel(client, None).unwrap();
        }
        assert_eq!(pool.spec.clients.len(), 2);

        let groups = sliplib_yaml::MultiDoc::parse(include_str!("../docs/example/group.yaml"))
            .unwrap()
            .documents()
            .iter()
            .map(|document| document.deserialize::<RoadwarriorGroup>().unwrap())
            .collect::<Vec<_>>();
        for group in &groups {
            let spec = serde_json::to_value(&group.spec).unwrap();
            GroupSpec::validate_cel(&spec, None).unwrap();
            for rule in spec["rules"].as_array().unwrap() {
                GroupRule::validate_cel(rule, None).unwrap();
            }
        }
        let rules = groups.iter().map(|group| group.spec.rules.len());
        assert_eq!(rules.collect::<Vec<_>>(), [4, 2]);
    }

    #[test]
    fn no_field_of_either_spec_is_nullable_in_its_crd() {
        for crd in [RoadwarriorPool::crd(), RoadwarriorGroup::crd()] {
            let crd = serde_json::to_value(crd).unwrap();
            let spec =
                crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
                    .to_string();
            assert!(!spec.contains("nullable"), "{spec}");
        }
    }
}
