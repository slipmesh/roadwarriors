//! On one node, every pool that names it: the interfaces of the agent's prefix that no running pool
//! names deleted, the ACL of the running pools applied, its interface converged from the pool and its
//! Secret, and each pool's status entry for the node applied.

use crate::acl::{self, GroupMissing};
use crate::check::{self, NodeNetworks};
use crate::crd::{RoadwarriorGroup, RoadwarriorPool};
use crate::handover::{self, Since};
use crate::metrics;
use crate::plan::{self, Outcome};
use crate::secret;
use anyhow::{Context, Result};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{Node, Secret};
use k8s_openapi::api::networking::v1::ServiceCIDR;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use kube::Api;
use kube::api::{Patch, PatchParams};
use kube::runtime::{WatchStreamExt, reflector, watcher};
use serde_json::{Value, json};
use sliplib_awg::genl::AwgClient;
use sliplib_awg::handshake;
use sliplib_awg::interface;
use sliplib_config::annotations::{INTERFACE_PREFIX_MESH, UPLINK_MARK, route_proto_id};
use sliplib_kube::{Agent, ApiTimeouts};
use sliplib_net::IpNet;
use sliplib_net::nft;
use sliplib_net::route::RtClient;
use sliplib_runtime::Shutdown;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const API_VERSION: &str = "slipmesh.net/v1alpha1";
const KIND: &str = "RoadwarriorPool";
const READY: &str = "Ready";
/// The route class of the clients' routes, whose protocol the node's annotation gives.
const ROUTE_CLASS: &str = "roadwarriors";
/// The reason of a pool that runs as it says.
const CONFIGURED: &str = "Configured";
/// The image's static `nft`.
const NFT: &str = "/nft";

/// What the node holds that a pass reads.
#[derive(Debug, Default, PartialEq)]
pub struct Facts {
    pub networks: NodeNetworks,
    /// `slipmesh.net/interface_prefix.mesh`.
    pub mesh_prefix: Option<String>,
    /// `slipmesh.net/uplink_mark`, when it is a number.
    pub uplink_mark: Option<u32>,
}

/// The node's InternalIPs, podCIDRs, mesh prefix and uplink mark, and every ServiceCIDR's
/// networks.
pub fn facts(node: &Node, service_cidrs: &[ServiceCIDR]) -> Facts {
    let internal_ips = node
        .status
        .iter()
        .flat_map(|status| status.addresses.iter().flatten())
        .filter(|address| address.type_ == "InternalIP")
        .filter_map(|address| address.address.parse().ok())
        .collect();
    let pod_cidrs = node
        .spec
        .iter()
        .flat_map(|spec| spec.pod_cidrs.iter().flatten())
        .filter_map(|cidr| cidr.parse().ok())
        .collect();
    let service_cidrs = service_cidrs
        .iter()
        .flat_map(|held| {
            held.spec
                .iter()
                .flat_map(|spec| spec.cidrs.iter().flatten())
        })
        .filter_map(|cidr| cidr.parse().ok())
        .collect();
    let mesh_prefix = node
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(INTERFACE_PREFIX_MESH))
        .cloned();
    Facts {
        networks: NodeNetworks {
            internal_ips,
            pod_cidrs,
            service_cidrs,
        },
        mesh_prefix,
        uplink_mark: uplink_mark(node),
    }
}

/// The mark of the node's annotation, none when it is missing or no number.
fn uplink_mark(node: &Node) -> Option<u32> {
    let value = node.metadata.annotations.as_ref()?.get(UPLINK_MARK)?;
    value
        .parse()
        .inspect_err(|error| {
            tracing::error!(annotation = UPLINK_MARK, value, %error, "not a number, so no mark is sent");
        })
        .ok()
}

/// The status patch of `pool` for `node`: its entry alone, under the node's field manager. A pool
/// that runs with a list that reaches the missing group `missing` is not ready. The condition
/// keeps the time of its last transition while its status and reason stay.
pub fn status_patch(
    node: &str,
    pool: &RoadwarriorPool,
    outcome: &Outcome,
    missing: Option<&GroupMissing>,
    now: &Time,
    applied: &mut Transitions,
    connected: &[(String, u64)],
) -> Value {
    let (ready, reason, message, interface, clients) = match (outcome, missing) {
        (Outcome::Run(entry), None) => (
            "True",
            CONFIGURED,
            String::new(),
            Some(&entry.name),
            entry.peers.len(),
        ),
        (Outcome::Run(entry), Some(missing)) => (
            "False",
            GroupMissing::REASON,
            missing.to_string(),
            Some(&entry.name),
            entry.peers.len(),
        ),
        (Outcome::Refused { reason, message }, _) => ("False", *reason, message.clone(), None, 0),
    };
    let name = pool.metadata.name.clone().unwrap_or_default();
    let stored = || {
        pool.status
            .iter()
            .flat_map(|status| &status.nodes)
            .find(|entry| entry.node == node)
            .and_then(|entry| entry.conditions.iter().find(|c| c.type_ == READY))
            .map(|held| Applied {
                status: held.status.clone(),
                reason: held.reason.clone(),
                since: held.last_transition_time.clone(),
            })
    };
    let held = applied.get(&name).cloned().or_else(stored);
    let since = match held {
        Some(held) if held.status == ready && held.reason == reason => held.since,
        _ => now.clone(),
    };
    applied.insert(
        name,
        Applied {
            status: ready.to_owned(),
            reason: reason.to_owned(),
            since: since.clone(),
        },
    );
    let mut entry = json!({
        "node": node,
        "observedGeneration": pool.metadata.generation.unwrap_or_default(),
        "clients": clients,
        "conditions": [{
            "type": READY,
            "status": ready,
            "reason": reason,
            "message": message,
            "lastTransitionTime": since,
        }],
    });
    if let Some(interface) = interface {
        entry["interface"] = json!(interface);
    }
    let connected: Vec<Value> = connected
        .iter()
        .filter_map(|(public_key, since)| {
            let since =
                Time(k8s_openapi::jiff::Timestamp::from_second(i64::try_from(*since).ok()?).ok()?);
            Some(json!({"publicKey": public_key, "since": since}))
        })
        .collect();
    if !connected.is_empty() {
        entry["connected"] = json!(connected);
    }
    json!({
        "apiVersion": API_VERSION,
        "kind": KIND,
        "status": {"nodes": [entry]},
    })
}

/// The routes the handshake loop keeps: the protocol, and per running pool's interface its index
/// and each client by public key.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Routing {
    pub protocol: u8,
    pub interfaces: BTreeMap<String, (u32, BTreeMap<String, RoutedClient>)>,
}

/// The protocol of the clients' routes, from the node's annotation of the class `roadwarriors`.
pub fn route_protocol(node: &Node) -> Result<u8> {
    let key = route_proto_id(ROUTE_CLASS);
    let value = node
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(&key))
        .with_context(|| format!("annotation {key} is missing"))?;
    value
        .parse()
        .with_context(|| format!("annotation {key}: {value:?} is not a protocol number"))
}

/// A client's addresses, and when it connected on another node of its pool, if it did.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutedClient {
    pub allowed_ips: Vec<IpNet>,
    pub elsewhere: Option<u64>,
}

/// The pools of `pools` that `planned` runs.
pub fn running<'a>(
    pools: &'a [RoadwarriorPool],
    planned: &[plan::Planned],
) -> Vec<&'a RoadwarriorPool> {
    pools
        .iter()
        .filter(|pool| {
            planned.iter().any(|planned| {
                Some(planned.pool.as_str()) == pool.metadata.name.as_deref()
                    && matches!(planned.outcome, Outcome::Run(_))
            })
        })
        .collect()
}

/// The running pools of `planned` whose interface has an index in `indexes`, with `protocol`, each
/// client with the `elsewhere` of its interface and key.
pub fn routing(
    planned: &[plan::Planned],
    indexes: &HashMap<String, u32>,
    protocol: u8,
    elsewhere: &Since,
) -> Routing {
    let interfaces = planned
        .iter()
        .filter_map(|planned| match &planned.outcome {
            Outcome::Run(entry) => Some(entry),
            Outcome::Refused { .. } => None,
        })
        .filter_map(|entry| {
            let index = *indexes.get(&entry.name)?;
            let peers = entry
                .peers
                .iter()
                .filter_map(|peer| {
                    let ips = peer.allowed_ips.as_ref()?;
                    let client = RoutedClient {
                        allowed_ips: ips.iter().map(|ip| ip.0).collect(),
                        elsewhere: elsewhere
                            .get(&(entry.name.clone(), peer.public_key.clone()))
                            .copied(),
                    };
                    Some((peer.public_key.clone(), client))
                })
                .collect();
            Some((entry.name.clone(), (index, peers)))
        })
        .collect();
    Routing {
        protocol,
        interfaces,
    }
}

/// The handshake loop for `routing`, which keeps each fresh client's routes under its protocol,
/// and the verdicts it publishes.
fn keep_routes(
    routing: Routing,
) -> Result<(
    JoinHandle<()>,
    watch::Receiver<handshake::ReconcileSnapshot>,
)> {
    // Sockets of its own: a kernel dump the pass runs on the same socket meanwhile fails with EBUSY.
    let rt = RtClient::connect().context("failed to open rtnetlink")?;
    let awg = AwgClient::connect().context("failed to open the amneziawg netlink family")?;
    let tracked = routing
        .interfaces
        .into_iter()
        .map(|(name, (index, peers))| handshake::TrackedInterface {
            name,
            index,
            peers: peers
                .into_iter()
                .map(|(public_key, client)| {
                    (
                        public_key,
                        handshake::TrackedPeer {
                            allowed_ips: client.allowed_ips,
                            elsewhere: client.elsewhere,
                        },
                    )
                })
                .collect(),
        })
        .collect();
    let (verdict, snapshots) = watch::channel(handshake::ReconcileSnapshot::default());
    let task = tokio::spawn(async move {
        handshake::run(rt, awg, tracked, routing.protocol, verdict).await;
    });
    Ok((task, snapshots))
}

/// The routes loop that runs, its routing, and the verdicts it publishes.
type Running = (
    Routing,
    JoinHandle<()>,
    watch::Receiver<handshake::ReconcileSnapshot>,
);

/// The loop's next verdict; never, without a loop or once it has ended.
async fn next_snapshot(
    snapshots: Option<&mut watch::Receiver<handshake::ReconcileSnapshot>>,
) -> Option<handshake::ReconcileSnapshot> {
    let Some(snapshots) = snapshots else {
        return std::future::pending().await;
    };
    if snapshots.changed().await.is_err() {
        return std::future::pending().await;
    }
    Some(snapshots.borrow_and_update().clone())
}

/// What this process last applied of each pool's `Ready` condition, by pool: the store lags its own
/// writes, and a pass that read it alone could keep applying two transition times in turn.
pub type Transitions = HashMap<String, Applied>;

#[derive(Debug, Clone, PartialEq)]
pub struct Applied {
    status: String,
    reason: String,
    since: Time,
}

/// The patch that drops `node`'s entry from a pool that no longer names it.
fn unowned() -> Value {
    json!({"apiVersion": API_VERSION, "kind": KIND})
}

fn field_manager(node: &str) -> PatchParams {
    PatchParams::apply(&format!("roadwarriors/{node}")).force()
}

/// Watches every pool and group, the Secrets of the pools' namespace, this node and every
/// ServiceCIDR until `shutdown`, and runs a pass on each change once each has been listed, each pass's running
/// clients sent to `clients`. A kernel error ends it.
pub async fn run(
    agent: Agent,
    shutdown: Shutdown,
    timeouts: &ApiTimeouts,
    prefix: &str,
    clients: &watch::Sender<metrics::Clients>,
) -> Result<()> {
    let pools: Api<RoadwarriorPool> = Api::all(agent.client.clone());
    let config = watcher::Config::default().timeout(timeouts.watch_secs);
    let (pool_store, pool_writer) = reflector::store();
    let (group_store, group_writer) = reflector::store();
    let (secret_store, secret_writer) = reflector::store();
    let (cidr_store, cidr_writer) = reflector::store();
    let mut pool_events = std::pin::pin!(reflector(
        pool_writer,
        watcher(pools.clone(), config.clone()).default_backoff()
    ));
    let mut group_events = std::pin::pin!(reflector(
        group_writer,
        watcher(
            Api::<RoadwarriorGroup>::all(agent.client.clone()),
            config.clone()
        )
        .default_backoff()
    ));
    let mut secret_events = std::pin::pin!(reflector(
        secret_writer,
        watcher(
            Api::<Secret>::namespaced(agent.client.clone(), secret::NAMESPACE),
            config.clone()
        )
        .default_backoff()
    ));
    let mut cidr_events = std::pin::pin!(reflector(
        cidr_writer,
        watcher(Api::<ServiceCIDR>::all(agent.client.clone()), config).default_backoff()
    ));
    let mut node_events = std::pin::pin!(sliplib_kube::watch_one::<Node>(
        Api::all(agent.client),
        &agent.node,
        timeouts
    ));
    let rt = RtClient::connect().context("failed to open rtnetlink")?;
    let mut awg = AwgClient::connect().context("failed to open the amneziawg netlink family")?;
    let mut listed = Listed::default();
    let mut node: Option<Node> = None;
    let mut applied = Transitions::new();
    let mut routes: Option<Running> = None;
    let mut held = Since::new();
    loop {
        tokio::select! {
            Some(event) = pool_events.next() => listed.pools |= done("RoadwarriorPool", event),
            Some(event) = group_events.next() => listed.groups |= done("RoadwarriorGroup", event),
            Some(event) = secret_events.next() => listed.secrets |= done("Secret", event),
            Some(event) = cidr_events.next() => listed.service_cidrs |= done("ServiceCIDR", event),
            Some(event) = node_events.next() => match event {
                Ok(watcher::Event::Apply(read) | watcher::Event::InitApply(read)) => node = Some(read),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "watch of this node failed, retrying"),
            },
            Some(snapshot) = next_snapshot(routes.as_mut().map(|(_, _, snapshots)| snapshots)) => {
                let elsewhere = handover::elsewhere(&pool_store.state().iter().map(|p| (**p).clone()).collect::<Vec<_>>(), &agent.node, prefix);
                let seen = handover::since_values(&held, &snapshot, &elsewhere);
                // A verdict that changes nothing it holds starts no pass.
                if seen == held {
                    continue;
                }
                held = seen;
            }
            () = shutdown.requested() => break,
        }
        let Some(node) = node.as_ref() else { continue };
        if !listed.all() {
            continue;
        }
        let pools_now: Vec<RoadwarriorPool> =
            pool_store.state().iter().map(|p| (**p).clone()).collect();
        let groups_now: Vec<RoadwarriorGroup> =
            group_store.state().iter().map(|g| (**g).clone()).collect();
        let secrets_now: Vec<Secret> = secret_store.state().iter().map(|s| (**s).clone()).collect();
        let cidrs_now: Vec<ServiceCIDR> =
            cidr_store.state().iter().map(|c| (**c).clone()).collect();
        let pass = Pass {
            pools: &pools,
            node_name: &agent.node,
            prefix,
            clients,
        };
        let wanted = pass
            .run(
                &rt,
                &mut awg,
                &mut applied,
                node,
                &pools_now,
                &groups_now,
                &secrets_now,
                &cidrs_now,
                &held,
            )
            .await?;
        // Restarted on every change: the loop seeds what it holds from the kernel's routes. A pass
        // that wants none leaves it as it runs, so that no routes are left unkept.
        if let Some(wanted) = wanted
            && routes.as_ref().map(|(running, ..)| running) != Some(&wanted)
        {
            if let Some((_, task, _)) = routes.take() {
                task.abort();
                let _ = task.await;
            }
            let (task, snapshots) = keep_routes(wanted.clone())?;
            routes = Some((wanted, task, snapshots));
        }
    }
    if let Some((_, task, _)) = routes {
        task.abort();
    }
    Ok(())
}

/// Whether each watch has been listed in full once; till then a pass would delete what a pool not
/// yet read runs.
#[derive(Default)]
struct Listed {
    pools: bool,
    groups: bool,
    secrets: bool,
    service_cidrs: bool,
}

impl Listed {
    fn all(&self) -> bool {
        self.pools && self.groups && self.secrets && self.service_cidrs
    }
}

/// Whether `event` ends a listing; a failed watch is logged and retried with kube's backoff.
fn done<K>(kind: &str, event: watcher::Result<watcher::Event<K>>) -> bool {
    match event {
        Ok(watcher::Event::InitDone) => true,
        Ok(_) => false,
        Err(e) => {
            tracing::warn!(kind, error = %e, "watch failed, retrying");
            false
        }
    }
}

struct Pass<'a> {
    pools: &'a Api<RoadwarriorPool>,
    node_name: &'a str,
    prefix: &'a str,
    clients: &'a watch::Sender<metrics::Clients>,
}

impl Pass<'_> {
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        rt: &RtClient,
        awg: &mut AwgClient,
        applied: &mut Transitions,
        node: &Node,
        pools: &[RoadwarriorPool],
        groups: &[RoadwarriorGroup],
        secrets: &[Secret],
        service_cidrs: &[ServiceCIDR],
        held: &Since,
    ) -> Result<Option<Routing>> {
        let facts = facts(node, service_cidrs);
        let Some(mesh_prefix) = facts.mesh_prefix else {
            tracing::debug!(
                annotation = INTERFACE_PREFIX_MESH,
                "this node has no mesh prefix yet; nothing is touched"
            );
            return Ok(None);
        };
        if let Err(clash) = check::prefixes_apart(self.prefix, &mesh_prefix) {
            tracing::error!(error = clash, "nothing is touched");
            return Ok(None);
        }
        let planned = plan::plan(
            pools,
            secrets,
            self.node_name,
            &facts.networks,
            self.prefix,
            facts.uplink_mark,
        );
        // First, so that a pool renamed on its port finds the port free.
        let links = rt
            .list_links_by_kind("amneziawg")
            .await
            .context("failed to list the amneziawg links")?;
        for (name, index) in plan::stale(&links, self.prefix, &planned) {
            tracing::info!(
                interface = name,
                "deleting an interface no running pool names"
            );
            rt.delete_link(*index)
                .await
                .with_context(|| format!("failed to delete interface {name}"))?;
        }
        // Before the interfaces, so that a client is held to its groups from its pool's first packet.
        let all: Vec<&RoadwarriorPool> = pools.iter().collect();
        let groups: Vec<&RoadwarriorGroup> = groups.iter().collect();
        let acl = acl::render(&running(pools, &planned), &all, &groups, self.prefix);
        nft::apply(Path::new(NFT), &acl.table)
            .await
            .context("failed to apply the ACL")?;
        for (pool, missing) in &acl.missing {
            tracing::warn!(pool, error = %missing, "a list of the pool drops at a missing group");
        }
        for planned in &planned {
            if let Outcome::Run(entry) = &planned.outcome {
                interface::ensure_interface(rt, awg, entry)
                    .await
                    .with_context(|| format!("pool {}: interface {}", planned.pool, entry.name))?;
            }
        }
        self.clients.send_replace(metrics::clients(&planned));
        self.report(pools, &planned, &acl.missing, applied, held)
            .await;
        let protocol = match route_protocol(node) {
            Ok(protocol) => protocol,
            Err(e) => {
                tracing::error!(
                    error = format!("{e:#}"),
                    "no route protocol; the routes loop is not started or changed"
                );
                return Ok(None);
            }
        };
        let mut indexes = HashMap::new();
        for planned in &planned {
            if let Outcome::Run(entry) = &planned.outcome
                && let Some(index) = rt
                    .link_index(&entry.name)
                    .await
                    .with_context(|| format!("failed to read interface {}", entry.name))?
            {
                indexes.insert(entry.name.clone(), index);
            }
        }
        let elsewhere = handover::elsewhere(pools, self.node_name, self.prefix);
        Ok(Some(routing(&planned, &indexes, protocol, &elsewhere)))
    }

    /// Each local pool's entry applied, and dropped from each pool that no longer names the node.
    async fn report(
        &self,
        pools: &[RoadwarriorPool],
        planned: &[plan::Planned],
        missing: &BTreeMap<String, GroupMissing>,
        applied: &mut Transitions,
        held: &Since,
    ) {
        let now = Time(k8s_openapi::jiff::Timestamp::now());
        let manager = field_manager(self.node_name);
        for pool in pools {
            let Some(patch) =
                patch_for(self.node_name, pool, planned, missing, &now, applied, held)
            else {
                continue;
            };
            let name = pool.metadata.name.as_deref().unwrap_or_default();
            if let Err(e) = self
                .pools
                .patch_status(name, &manager, &Patch::Apply(&patch))
                .await
            {
                tracing::warn!(pool = name, error = %e, "failed to apply the status");
            }
        }
    }
}

/// The status patch `pool` gets from `node`: its entry where the node runs it, the drop of the
/// entry where the node no longer does, and none where the node never had one.
fn patch_for(
    node: &str,
    pool: &RoadwarriorPool,
    planned: &[plan::Planned],
    missing: &BTreeMap<String, GroupMissing>,
    now: &Time,
    applied: &mut Transitions,
    held: &Since,
) -> Option<Value> {
    let name = pool.metadata.name.as_deref().unwrap_or_default();
    match planned.iter().find(|planned| planned.pool == name) {
        Some(planned) => {
            let connected = match &planned.outcome {
                Outcome::Run(entry) => handover::connected(held, &entry.name),
                Outcome::Refused { .. } => Vec::new(),
            };
            Some(status_patch(
                node,
                pool,
                &planned.outcome,
                missing.get(name),
                now,
                applied,
                &connected,
            ))
        }
        None if has_entry(pool, node) => Some(unowned()),
        None => None,
    }
}

fn has_entry(pool: &RoadwarriorPool, node: &str) -> bool {
    pool.status
        .iter()
        .flat_map(|status| &status.nodes)
        .any(|entry| entry.node == node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sliplib_secrets::wireguard::PrivateKey;

    fn node(value: Value) -> Node {
        serde_json::from_value(value).unwrap()
    }

    fn service_cidr(cidrs: &[&str]) -> ServiceCIDR {
        serde_json::from_value(
            json!({"metadata": {"name": "kubernetes"}, "spec": {"cidrs": cidrs}}),
        )
        .unwrap()
    }

    #[test]
    fn the_facts_are_the_nodes_internal_ips_pod_cidrs_and_mesh_prefix_and_every_service_cidr() {
        let node = node(json!({
            "metadata": {
                "name": "node-a",
                "annotations": {"slipmesh.net/interface_prefix.mesh": "mesh-"},
            },
            "spec": {"podCIDRs": ["198.51.100.0/24", "2001:db8:2::/64"]},
            "status": {"addresses": [
                {"type": "InternalIP", "address": "192.0.2.10"},
                {"type": "ExternalIP", "address": "203.0.113.200"},
                {"type": "Hostname", "address": "node-a"},
                {"type": "InternalIP", "address": "2001:db8::10"},
            ]},
        }));
        let services = [service_cidr(&["198.18.0.0/16", "2001:db8:1::/108"])];
        assert_eq!(
            facts(&node, &services),
            Facts {
                networks: NodeNetworks {
                    internal_ips: vec![
                        "192.0.2.10".parse().unwrap(),
                        "2001:db8::10".parse().unwrap()
                    ],
                    pod_cidrs: vec![
                        "198.51.100.0/24".parse().unwrap(),
                        "2001:db8:2::/64".parse().unwrap()
                    ],
                    service_cidrs: vec![
                        "198.18.0.0/16".parse().unwrap(),
                        "2001:db8:1::/108".parse().unwrap()
                    ],
                },
                mesh_prefix: Some("mesh-".to_owned()),
                uplink_mark: None,
            }
        );
        assert_eq!(
            facts(
                &super::tests::node(json!({"metadata": {"name": "node-a"}})),
                &[]
            ),
            Facts::default()
        );
    }

    fn pool(status: Value) -> RoadwarriorPool {
        serde_json::from_value(json!({
            "apiVersion": "slipmesh.net/v1alpha1",
            "kind": "RoadwarriorPool",
            "metadata": {"name": "north", "generation": 3},
            "spec": {
                "nodes": ["node-a"],
                "port": 51820,
                "address": "203.0.113.1/27",
                "endpoint": "node-a.example.com",
                "secretName": "north",
            },
            "status": status,
        }))
        .unwrap()
    }

    fn time(secs: i64) -> Time {
        Time(k8s_openapi::jiff::Timestamp::from_second(secs).unwrap())
    }

    fn run() -> Outcome {
        let entry: sliplib_config::awg::InterfaceEntry = serde_json::from_value(json!({
            "name": "rw-north",
            "listen_port": 51820,
            "addresses": [],
            "obfuscation": {},
            "private_key": PrivateKey::generate().expose(),
            "peers": [{"public_key": "AAAA"}, {"public_key": "BBBB"}],
        }))
        .unwrap();
        Outcome::Run(Box::new(entry))
    }

    fn refused() -> Outcome {
        Outcome::Refused {
            reason: "Overlap",
            message: "the pool's network overlaps".to_owned(),
        }
    }

    fn entry(patch: &Value) -> &Value {
        assert_eq!(patch["apiVersion"], "slipmesh.net/v1alpha1");
        assert_eq!(patch["kind"], "RoadwarriorPool");
        let nodes = patch["status"]["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 1, "{patch}");
        &nodes[0]
    }

    #[test]
    fn a_running_pool_reports_its_interface_and_clients_configured() {
        let patch = status_patch(
            "node-a",
            &pool(json!(null)),
            &run(),
            None,
            &time(1000),
            &mut Transitions::default(),
            &[],
        );
        let entry = entry(&patch);
        assert_eq!(entry["node"], "node-a");
        assert_eq!(entry["observedGeneration"], 3);
        assert_eq!(entry["interface"], "rw-north");
        assert_eq!(entry["clients"], 2);
        let ready = &entry["conditions"][0];
        assert_eq!(
            (
                &ready["type"],
                &ready["status"],
                &ready["reason"],
                &ready["message"]
            ),
            (
                &json!("Ready"),
                &json!("True"),
                &json!(CONFIGURED),
                &json!("")
            )
        );
        assert_eq!(ready["lastTransitionTime"], json!(time(1000)));
    }

    #[test]
    fn the_connected_clients_are_in_the_entry_by_key_with_their_time_and_left_out_when_none() {
        let patch = |connected: &[(String, u64)]| {
            status_patch(
                "node-a",
                &pool(json!(null)),
                &run(),
                None,
                &time(1000),
                &mut Transitions::default(),
                connected,
            )
        };
        let connected = [
            ("AAAA".to_owned(), 1_702_807_200),
            ("BBBB".to_owned(), 1_702_807_260),
        ];
        assert_eq!(
            entry(&patch(&connected))["connected"],
            json!([
                {"publicKey": "AAAA", "since": "2023-12-17T10:00:00Z"},
                {"publicKey": "BBBB", "since": "2023-12-17T10:01:00Z"},
            ])
        );
        assert!(entry(&patch(&[])).get("connected").is_none());
    }

    #[test]
    fn a_running_pool_its_acl_cannot_hold_keeps_its_interface_and_reports_the_missing_group() {
        let missing = acl::GroupMissing {
            group: "staff".to_owned(),
            by: "client laptop of pool north".to_owned(),
        };
        let patch = status_patch(
            "node-a",
            &pool(json!(null)),
            &run(),
            Some(&missing),
            &time(1000),
            &mut Transitions::default(),
            &[],
        );
        let held = entry(&patch);
        assert_eq!(held["interface"], "rw-north");
        assert_eq!(held["clients"], 2);
        let ready = &held["conditions"][0];
        assert_eq!(
            (&ready["status"], &ready["reason"], &ready["message"]),
            (
                &json!("False"),
                &json!("GroupMissing"),
                &json!(missing.to_string())
            )
        );
        // A refused pool keeps its own reason.
        let refused = status_patch(
            "node-a",
            &pool(json!(null)),
            &refused(),
            Some(&missing),
            &time(1000),
            &mut Transitions::default(),
            &[],
        );
        assert_eq!(entry(&refused)["conditions"][0]["reason"], json!("Overlap"));
    }

    #[test]
    fn the_acl_holds_the_pools_that_run() {
        let north = pool(json!(null));
        let south = {
            let mut south = pool(json!(null));
            south.metadata.name = Some("south".to_owned());
            south
        };
        let pools = [north, south];
        let held: Vec<Option<&str>> = running(
            &pools,
            &[planned("north", run()), planned("south", refused())],
        )
        .iter()
        .map(|pool| pool.metadata.name.as_deref())
        .collect();
        assert_eq!(held, [Some("north")]);
    }

    #[test]
    fn a_refused_pool_reports_its_reason_and_message_and_no_interface() {
        let patch = status_patch(
            "node-a",
            &pool(json!(null)),
            &refused(),
            None,
            &time(1000),
            &mut Transitions::default(),
            &[],
        );
        let entry = entry(&patch);
        assert!(entry.get("interface").is_none(), "{entry}");
        assert_eq!(entry["clients"], 0);
        let ready = &entry["conditions"][0];
        assert_eq!(
            (&ready["status"], &ready["reason"], &ready["message"]),
            (
                &json!("False"),
                &json!("Overlap"),
                &json!("the pool's network overlaps")
            )
        );
    }

    // An unchanged status applies as a no-op, so the pool's own watch sees no change from it.
    #[test]
    fn a_condition_keeps_its_transition_time_until_its_status_or_reason_changes() {
        let held = |reason: &str, status: &str, node: &str| {
            json!({"nodes": [{
                "node": node,
                "observedGeneration": 2,
                "clients": 2,
                "conditions": [{
                    "type": "Ready",
                    "status": status,
                    "reason": reason,
                    "message": "",
                    "lastTransitionTime": time(500),
                }],
            }]})
        };
        let transition = |status: Value, outcome: &Outcome| {
            let patch = status_patch(
                "node-a",
                &pool(status),
                outcome,
                None,
                &time(1000),
                &mut Transitions::default(),
                &[],
            );
            entry(&patch)["conditions"][0]["lastTransitionTime"].clone()
        };
        assert_eq!(
            transition(held(CONFIGURED, "True", "node-a"), &run()),
            json!(time(500))
        );
        assert_eq!(
            transition(held("Overlap", "False", "node-a"), &run()),
            json!(time(1000))
        );
        assert_eq!(
            transition(held(CONFIGURED, "True", "node-a"), &refused()),
            json!(time(1000))
        );
        // Another node's entry is that node's.
        assert_eq!(
            transition(held(CONFIGURED, "True", "node-b"), &run()),
            json!(time(1000))
        );
        // Refused for another reason.
        assert_eq!(
            transition(held("NameTooLong", "False", "node-a"), &refused()),
            json!(time(1000))
        );
    }

    // The pool's watch can lag this process's own writes: what it applied decides first, and the
    // stored condition only seeds it.
    #[test]
    fn a_transition_is_what_this_process_last_applied_seeded_from_the_store() {
        let stored = json!({"nodes": [{
            "node": "node-a",
            "observedGeneration": 2,
            "clients": 2,
            "conditions": [{
                "type": "Ready",
                "status": "True",
                "reason": CONFIGURED,
                "message": "",
                "lastTransitionTime": time(500),
            }],
        }]});
        let since = |patch: &Value| entry(patch)["conditions"][0]["lastTransitionTime"].clone();
        let mut applied = Transitions::default();
        let seeded = status_patch(
            "node-a",
            &pool(stored.clone()),
            &run(),
            None,
            &time(1000),
            &mut applied,
            &[],
        );
        assert_eq!(since(&seeded), json!(time(500)));

        // Refused, then running again, while the store still shows the old condition.
        let refused_at = status_patch(
            "node-a",
            &pool(stored.clone()),
            &refused(),
            None,
            &time(1001),
            &mut applied,
            &[],
        );
        assert_eq!(since(&refused_at), json!(time(1001)));
        let again = status_patch(
            "node-a",
            &pool(stored.clone()),
            &run(),
            None,
            &time(1002),
            &mut applied,
            &[],
        );
        assert_eq!(since(&again), json!(time(1002)));
        let steady = status_patch(
            "node-a",
            &pool(stored),
            &run(),
            None,
            &time(1003),
            &mut applied,
            &[],
        );
        assert_eq!(since(&steady), json!(time(1002)));
    }

    fn planned(pool: &str, outcome: Outcome) -> plan::Planned {
        plan::Planned {
            pool: pool.to_owned(),
            outcome,
        }
    }

    #[test]
    fn a_local_pool_gets_its_entry_and_one_that_left_the_node_loses_it() {
        let with_entry =
            pool(json!({"nodes": [{"node": "node-a", "observedGeneration": 2, "clients": 0}]}));
        let held = Since::from([
            (("rw-north".to_owned(), "AAAA".to_owned()), 1_702_807_200),
            (("rw-south".to_owned(), "BBBB".to_owned()), 1_702_807_260),
        ]);
        let patch = |pool: &RoadwarriorPool, planned: &[plan::Planned]| {
            patch_for(
                "node-a",
                pool,
                planned,
                &BTreeMap::new(),
                &time(1000),
                &mut Transitions::default(),
                &held,
            )
        };
        let local = patch(&pool(json!(null)), &[planned("north", run())]).unwrap();
        assert_eq!(entry(&local)["node"], "node-a");
        // Only the clients of the pool's own interface.
        let connected = entry(&local)["connected"].as_array().unwrap();
        assert_eq!(connected.len(), 1, "{local}");
        assert_eq!(connected[0]["publicKey"], "AAAA");
        // Each pool by its own missing group, and no other pool's.
        let reason = |missing: &str| {
            let missing = BTreeMap::from([(
                missing.to_owned(),
                acl::GroupMissing {
                    group: "gone".to_owned(),
                    by: "client laptop".to_owned(),
                },
            )]);
            let patch = patch_for(
                "node-a",
                &pool(json!(null)),
                &[planned("north", run())],
                &missing,
                &time(1000),
                &mut Transitions::default(),
                &Since::new(),
            )
            .unwrap();
            entry(&patch)["conditions"][0]["reason"].clone()
        };
        assert_eq!(reason("north"), json!("GroupMissing"));
        assert_eq!(reason("south"), json!(CONFIGURED));
        // A patch of no status drops what this node's field manager applied.
        assert_eq!(
            patch(&with_entry, &[planned("south", run())]),
            Some(json!({"apiVersion": "slipmesh.net/v1alpha1", "kind": "RoadwarriorPool"}))
        );
        assert_eq!(patch(&pool(json!(null)), &[]), None);
        assert_eq!(
            field_manager("node-a").field_manager.as_deref(),
            Some("roadwarriors/node-a")
        );
        assert!(field_manager("node-a").force);
    }

    #[test]
    fn a_pass_waits_for_every_listing_and_a_listing_ends_at_init_done() {
        let event = |event: watcher::Event<Node>| done("Node", Ok(event));
        assert!(event(watcher::Event::InitDone));
        assert!(!event(watcher::Event::Init));
        assert!(!event(watcher::Event::Apply(node(
            json!({"metadata": {"name": "node-a"}})
        ))));
        assert!(!done::<Node>(
            "Node",
            Err(watcher::Error::NoResourceVersion)
        ));

        let all = |pools, groups, secrets, service_cidrs| {
            Listed {
                pools,
                groups,
                secrets,
                service_cidrs,
            }
            .all()
        };
        assert!(all(true, true, true, true));
        for one_not in 0..4 {
            let listed: Vec<bool> = (0..4).map(|at| at != one_not).collect();
            assert!(
                !all(listed[0], listed[1], listed[2], listed[3]),
                "{listed:?}"
            );
        }
    }

    #[test]
    fn the_uplink_mark_is_the_nodes_annotation_when_it_is_a_number_and_none_otherwise() {
        let annotated = |value: Option<&str>| {
            let annotations: serde_json::Map<String, Value> = value
                .map(|value| ("slipmesh.net/uplink_mark".to_owned(), json!(value)))
                .into_iter()
                .collect();
            node(json!({"metadata": {"name": "node-a", "annotations": annotations}}))
        };
        for (value, mark) in [
            (Some("1048576"), Some(1_048_576)),
            (Some("4294967295"), Some(u32::MAX)),
            (None, None),
            (Some("lots"), None),
            (Some("0x100000"), None),
            (Some("-1"), None),
            (Some("4294967296"), None),
        ] {
            assert_eq!(facts(&annotated(value), &[]).uplink_mark, mark, "{value:?}");
        }
    }

    #[test]
    fn the_route_protocol_is_the_nodes_annotation_of_the_roadwarriors_class() {
        let annotated = |value: Option<&str>| {
            let mut annotations = serde_json::Map::new();
            if let Some(value) = value {
                annotations.insert(
                    "slipmesh.net/route_proto_id.roadwarriors".to_owned(),
                    json!(value),
                );
            }
            node(json!({"metadata": {"name": "node-a", "annotations": annotations}}))
        };
        assert_eq!(route_protocol(&annotated(Some("151"))).unwrap(), 151);
        let missing = format!("{:#}", route_protocol(&annotated(None)).unwrap_err());
        assert!(
            missing.contains("slipmesh.net/route_proto_id.roadwarriors"),
            "{missing}"
        );
        assert!(route_protocol(&annotated(Some("lots"))).is_err());
    }

    #[test]
    fn the_routes_are_each_running_pools_clients_on_its_interface() {
        let entry: sliplib_config::awg::InterfaceEntry = serde_json::from_value(json!({
            "name": "rw-north",
            "listen_port": 51820,
            "addresses": [],
            "obfuscation": {},
            "private_key": PrivateKey::generate().expose(),
            "peers": [
                {"public_key": "AAAA", "allowed_ips": ["203.0.113.5/32", "2001:db8::5/128"]},
                {"public_key": "BBBB", "allowed_ips": ["203.0.113.6/32"]},
            ],
        }))
        .unwrap();
        let gone: sliplib_config::awg::InterfaceEntry = serde_json::from_value(json!({
            "name": "rw-gone",
            "listen_port": 51821,
            "addresses": [],
            "obfuscation": {},
            "private_key": PrivateKey::generate().expose(),
            "peers": [],
        }))
        .unwrap();
        let planned = [
            planned("north", Outcome::Run(Box::new(entry))),
            planned("south", refused()),
            // An interface without an index is none the kernel holds.
            planned("gone", Outcome::Run(Box::new(gone))),
        ];
        let indexes = HashMap::from([("rw-north".to_owned(), 7)]);
        let net = |cidr: &str| cidr.parse::<IpNet>().unwrap();
        // One client connected on another node, another interface's with the same key ignored.
        let elsewhere = Since::from([
            (("rw-north".to_owned(), "AAAA".to_owned()), 1_700_000_050),
            (("rw-south".to_owned(), "BBBB".to_owned()), 1_700_000_060),
        ]);
        assert_eq!(
            routing(&planned, &indexes, 151, &elsewhere),
            Routing {
                protocol: 151,
                interfaces: BTreeMap::from([(
                    "rw-north".to_owned(),
                    (
                        7,
                        BTreeMap::from([
                            (
                                "AAAA".to_owned(),
                                RoutedClient {
                                    allowed_ips: vec![
                                        net("203.0.113.5/32"),
                                        net("2001:db8::5/128")
                                    ],
                                    elsewhere: Some(1_700_000_050),
                                }
                            ),
                            (
                                "BBBB".to_owned(),
                                RoutedClient {
                                    allowed_ips: vec![net("203.0.113.6/32")],
                                    elsewhere: None,
                                }
                            ),
                        ])
                    )
                )]),
            }
        );
    }

    #[tokio::test]
    async fn the_next_verdict_is_what_the_loop_sent_and_never_comes_without_a_loop_or_after_it() {
        let wait = std::time::Duration::from_millis(50);
        let sent = handshake::ReconcileSnapshot {
            taken_unix: 5,
            ..Default::default()
        };
        let (sender, mut receiver) = watch::channel(handshake::ReconcileSnapshot::default());
        // The value a channel starts with is not a verdict.
        assert!(
            tokio::time::timeout(wait, next_snapshot(Some(&mut receiver)))
                .await
                .is_err()
        );
        sender.send_replace(sent.clone());
        assert_eq!(next_snapshot(Some(&mut receiver)).await, Some(sent));
        assert!(
            tokio::time::timeout(wait, next_snapshot(None))
                .await
                .is_err()
        );
        drop(sender);
        assert!(
            tokio::time::timeout(wait, next_snapshot(Some(&mut receiver)))
                .await
                .is_err()
        );
    }
}
