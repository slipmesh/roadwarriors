# roadwarriors

The road warrior agent of [slipmesh](https://github.com/slipmesh): a DaemonSet that runs each
`RoadwarriorPool` on the nodes it names, as an AmneziaWG interface with its clients and their
routes.

## The resources

Both are `slipmesh.net/v1alpha1` and cluster-scoped. [`deploy/pool-crd.yaml`](deploy/pool-crd.yaml)
and [`deploy/group-crd.yaml`](deploy/group-crd.yaml) are their CRDs. After a change to the types,
write them again:

```bash
cargo run -- crd pool > deploy/pool-crd.yaml
cargo run -- crd group > deploy/group-crd.yaml
```

### `RoadwarriorPool`

One per pool; the agent names the pool's interface after it, behind its own prefix.
[`docs/example/pool.yaml`](docs/example/pool.yaml) has every field:

- `nodes`: the nodes that run the pool, by `Node` name;
- `port`: the UDP port it listens on;
- `address`: the node's IPv4 address in the pool, with the pool's prefix length, and `address6`
  the same for IPv6, which may be left out;
- `endpoint`: the host or address client configs dial, at `port`;
- `dns`: the `DNS =` of client configs; left out, configs carry none;
- `secretName`: the pool's Secret, below;
- `clients`, each with `publicKey`, `name`, `allowedIPs`, its addresses, and `groups`, the
  `RoadwarriorGroup`s it is held to, in the order they are tried.

`status.nodes` holds one entry per node, which that node writes: `observedGeneration`, the
`interface`, the count of `clients` configured on it, the `Ready` condition, and `connected`, the
clients connected to the node, each by `publicKey` with `since`, the handshake at which the node
saw it connect, or come back from another node. The entry has no `connected` while none is.

The pool's Secret is an `Opaque` one in the namespace `slipmesh`: `awg.private_key`, the pool's
private key in base64, and one `awg.obfuscation.<field>` per field of sliplib's `Obfuscation` the
pool sets, each a string (`"4"`, `5000-5099`). A pool of plain WireGuard holds the key alone.
[`docs/example/secret.yaml`](docs/example/secret.yaml) is one.

### `RoadwarriorGroup`

[`docs/example/group.yaml`](docs/example/group.yaml) holds a group with each kind of rule, and
`all`, which restricts nothing. `rules` is ordered, each with:

- `action`: `allow` or `deny`;
- one destination: `prefix`, a network, or `group`, the `allowedIPs` of that group's clients in
  every pool;
- `protocol`: `tcp`, `udp`, `icmp` or `icmpv6`; left out, any;
- `ports`, only with `tcp` or `udp`: each a port or `<first>-<last>`; left out, every port.

What a client starts is held to its groups' rules in its order, the first match deciding; no match
is a deny. Replies, and connections from elsewhere to the client, are not held to them. A
destination is matched as the client sent it, before a Service address is translated.

A group a client lists or a rule names without its `RoadwarriorGroup` still holds the clients that
list it, and has no rules: a client's list that reaches it drops there. A pool on the node with
such a list is not ready, with the reason `GroupMissing`.

## Running the agent

```bash
kubectl apply -f deploy/pool-crd.yaml -f deploy/group-crd.yaml -f deploy/namespace.yaml
kubectl apply -f deploy/daemonset.yaml
```

The manifest sets no resource requests or limits: add your own.

[`deploy/daemonset.yaml`](deploy/daemonset.yaml) runs
`roadwarriors run --interface-prefix=rw- --metrics=<address:port>` on every node, in `slipmesh`,
with its RBAC. On each change to a pool, a group, a Secret in `slipmesh`, its node or a ServiceCIDR,
and when a client connects or leaves, the agent:

- deletes each `amneziawg` interface of its prefix that no running pool names, a refused pool's
  included, once it has listed the pools, the groups and the Secrets;
- applies the ACL of the pools it runs as the nftables table `inet roadwarriors`, hooked on
  prerouting before DNAT;
- runs each pool that names the node as an AmneziaWG interface named `rw-<pool>`, with its key,
  port, obfuscation and, where the node carries the annotation `slipmesh.net/uplink_mark`, that
  firewall mark, and a peer per client. The mark makes the module look up the route of its replies
  with it, so that the node's rule for the mark sends a handshake reply out the way the request
  came in; without the annotation the agent sends no mark, and one the interface already has stays;
- applies each pool's `status.nodes` entry for the node;
- routes each client's `allowedIPs` through its pool's interface in `main` while its handshake is
  under 180 s old and later than the `since` another node of the pool gives the client, under the
  protocol of the node's annotation `slipmesh.net/route_proto_id.roadwarriors`; without the
  annotation it starts no routes loop. A client's route therefore goes when it connects on another
  node, or 180 s after its last handshake.

It changes nothing until the node carries the annotation `slipmesh.net/interface_prefix.mesh`. A
kernel error ends it, and the kubelet restarts it.

`--metrics` is where `/metrics` is served; the DaemonSet gives `status.hostIP` and port 9479. Each
scrape reads the running pools' interfaces, and each client has
`slipmesh_roadwarriors_receive_bytes_total{pool,client}` and
`slipmesh_roadwarriors_transmit_bytes_total{pool,client}`, and, once it has handshaken,
`slipmesh_roadwarriors_last_handshake_timestamp_seconds{pool,client}`. A scrape that cannot read an
interface fails.

## The client tool

`slipmesh-rw` edits a pool's manifest and its Secret, and prints the config a client imports. It
reads the pool's Secret manifest decrypted, from a file or, as `-`, from stdin, so
`sops -d secret.yaml | slipmesh-rw … --secret -` works. A release carries it for Linux, statically
linked, as `slipmesh-rw-linux-amd64` and `slipmesh-rw-linux-arm64`, with `SHA256SUMS`:

```bash
gh release download --repo slipmesh/roadwarriors --pattern slipmesh-rw-linux-amd64 --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

Elsewhere, Windows among them, it builds with `cargo build --release --bin slipmesh-rw`.

- `slipmesh-rw add --pool <file> --name <name> --allowed-ips <list> --groups <list>` adds a client,
  the lists comma-separated.
  - With `--public-key <key>`, the client's own key, the manifest is all it changes.
  - Without it, `slipmesh-rw` generates the client's key, and `--secret <file>` is needed: the
    config that holds the key is printed once, and the key is kept nowhere else.
- `slipmesh-rw remove --pool <file> --name <name>` removes a client.
- `slipmesh-rw config --pool <file> --secret <file> --name <name>` prints a client's config, its
  private key a placeholder unless `--private-key-file <file>` gives it, `-` reading stdin.
- `slipmesh-rw secret --pool <file>` prints a new Secret for the pool, its key and obfuscation
  generated; with `--plain`, for a pool of plain WireGuard, its key alone.
- `slipmesh-rw secret --pool <file> <secret>`, `-` reading stdin, prints that Secret with each
  `--set <key>=<value>` applied; an empty value removes the key. `awg.private_key` takes only
  `new`, which generates a key, and `awg.obfuscation.header_protection_key` only `new` or an empty
  value. `slipmesh-rw` writes every key under `data`, so that a removal reaches the cluster under
  client-side apply.

`add` and `config` take `--endpoint <host>` to dial in place of the pool's `endpoint`, `--qr` to
print the config as a QR code too, and `--invert` to swap the code's dark and light modules. The
manifest is written back without its comments. A config carries the pool's decoys `I1` to `I5`
where its Secret sets them; one with long decoys does not fit a QR code, and `--qr` then fails
before the manifest is written, so such a config goes over as a file.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo deny --locked check licenses bans sources
```

The ACL's test needs root and `nft` in `/usr/sbin`, and makes network namespaces of its own:

```bash
cargo test --test acl --config "target.'cfg(target_os = \"linux\")'.runner = 'sudo'" -- --ignored
```

CI runs all of it on every pull request. A license a dependency may come with is allowed in
[`deny.toml`](deny.toml) and repeated in [`about.toml`](about.toml). Code style:
[docs/CODESTYLE.md](docs/CODESTYLE.md).

## Release

1. Run the Release PR workflow under Actions, with a version or none to take it from the commits
   since the last tag. It opens `chore: release vX.Y.Z`, which bumps `Cargo.toml` and
   `Cargo.lock`, pins `deploy/daemonset.yaml`'s image to `vX.Y.Z` and regenerates `CHANGELOG.md`.
2. Merging that pull request builds `ghcr.io/slipmesh/roadwarriors:sha-<commit>`, tags it
   `vX.Y.Z`, tags the commit and creates a GitHub Release with both CRDs, the namespace, the
   DaemonSet, `slipmesh-rw` for Linux and the notices attached.

## License

MIT or Apache-2.0, at your option - see [`LICENSE-MIT`](./LICENSE-MIT) and
[`LICENSE-APACHE`](./LICENSE-APACHE). The image carries the licenses and notices of what is linked
into the binary in `/usr/share/licenses/roadwarriors/`, and those of its static `nft` in
`/usr/share/licenses/nft/`.
