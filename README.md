# roadwarriors

The road warrior agent of [slipmesh](https://github.com/slipmesh): a DaemonSet that runs each
`RoadwarriorPool` on the nodes it names, as an AmneziaWG interface with its clients, their routes
and their ACL.

## The resources

Both are `slipmesh.net/v1alpha1` and cluster-scoped. [`deploy/pool-crd.yaml`](deploy/pool-crd.yaml)
and [`deploy/group-crd.yaml`](deploy/group-crd.yaml) are their CRDs, as `roadwarriors crd pool` and
`roadwarriors crd group` print them; a test fails when a file and the types differ, so after a
change to the types, write them again:

```bash
cargo run -- crd pool > deploy/pool-crd.yaml
cargo run -- crd group > deploy/group-crd.yaml
```

The API server refuses what breaks a rule below. Every list and string is bounded, which it needs
to size the rules' cost; CI applies both CRDs and the examples to a throwaway cluster, since no
local evaluator sizes them.

### `RoadwarriorPool`

One per pool; the agent names the pool's interface after it, behind its own prefix.
[`docs/example/pool.yaml`](docs/example/pool.yaml) has every field:

- `nodes`: the nodes that run the pool, by `Node` name, at least one;
- `port`: the UDP port it listens on;
- `address`: the node's IPv4 address in the pool, with the pool's prefix length, and `address6`
  the same for IPv6, which may be left out;
- `endpoint`: the host or address client configs dial, at `port`;
- `dns`: the `DNS =` of client configs, addresses; left out, configs carry none;
- `secretName`: the pool's Secret, below;
- `clients`, at most 256, each with:
  - `publicKey`: its WireGuard public key, unique in the pool;
  - `name`: unique in the pool;
  - `allowedIPs`: its addresses, at least one, each a network with no host bits set and not `/0`;
  - `groups`: the `RoadwarriorGroup`s it is held to, in the order they are tried, at least one,
    none twice.

`status.nodes` holds one entry per node, which that node writes: `observedGeneration`, the
`interface`, left out when its name would not fit the kernel's 15 bytes, the count of `clients`
configured on it, and the `Ready` condition. The condition's reason is one of `Configured`,
`Overlap`, `SecretUnreadable`, `GroupMissing`, `ClientsOverlap`, `KernelRefused` and `NameTooLong`.

The pool's Secret is an `Opaque` one in the namespace `slipmesh`. `awg.private_key` is the pool's
private key in base64, and each `awg.obfuscation.<field>` one field of the AmneziaWG obfuscation,
named as sliplib's `Obfuscation` names it and read as the YAML scalar its string holds: `"4"` a
number, `5000-5099` a range. A pool of plain WireGuard holds the key alone. Any other key is
refused, and so are an empty or null value and an obfuscation the kernel module would refuse. A key
is read from `stringData`, else from `data`. [`docs/example/secret.yaml`](docs/example/secret.yaml)
is one, written under `stringData` to be read; `rw` writes `data`.

### `RoadwarriorGroup`

[`docs/example/group.yaml`](docs/example/group.yaml) holds a group with each kind of rule, and `all`, which
restricts nothing. `rules` is
ordered, at least one, each with:

- `action`: `allow` or `deny`;
- one destination: `prefix`, a network, or `group`, the `allowedIPs` of that group's clients in
  every pool;
- `protocol`: `tcp`, `udp`, `icmp` or `icmpv6`; left out, any;
- `ports`: each a port or `<first>-<last>`, with no leading zero, only with `tcp` or `udp`; left
  out, every port.

What a client starts is held to its groups' rules in its order, a group's rules in theirs, and the
first match decides; no match is a deny. Replies, and connections from elsewhere to the client, are
not held to them.

## The client tool

`rw` edits a pool's manifest, prints the config a client imports, and prints or edits the pool's
Secret. It reads the pool's Secret manifest decrypted, from a file or, as `-`, from stdin, so
`sops -d secret.yaml | rw … --secret -` works. It runs wherever the manifests are, Windows among
them:

```bash
cargo build --release --bin rw
```

- `rw add --pool <file> --name <name> --allowed-ips <list> --groups <list>` adds a client: the
  lists comma-separated, a bare address in `--allowed-ips` a host, the groups in the order they
  are tried.
  - With `--public-key <key>`, the client's own key, the manifest is all it changes.
  - Without it, `rw` generates the client's key, and `--secret <file>` is needed: the config that
    holds the key is printed once, and the key is kept nowhere else.
- `rw remove --pool <file> --name <name>` removes a client.
- `rw config --pool <file> --secret <file> --name <name>` prints a client's config, its private
  key a placeholder unless `--private-key-file <file>` gives it, `-` reading stdin. No key goes on
  the command line, where shell history and the process list keep it, and only one of the two
  files can be stdin.
- `rw secret --pool <file> --plain` prints a new Secret for a pool of plain WireGuard, named as
  the pool's `secretName`, its key generated.
- `rw secret --pool <file> <secret>`, `-` reading stdin, prints that Secret with each
  `--set <key>=<value>` applied: `awg.obfuscation.<field>=<value>` sets a field, an empty value
  removes it, and `awg.private_key=new` generates a new key, the only value it takes;
  `awg.obfuscation.header_protection_key`, the one secret among the fields, takes `new` the same
  way, or an empty value. Every other key is kept, the result is read back as above before it is
  printed, and every key is written base64 under `data`: with client-side apply, Argo CD's
  default, a key removed from the write-only `stringData` would stay in the cluster. A removal
  names a key the Secret holds. A new Secret with obfuscation needs the sliplib release that mints
  one.

`add` and `config` take `--endpoint <host>` to dial in place of the pool's `endpoint`, `--qr` to
print the config as a QR code too, and `--invert` to swap the code's dark and light modules for a
scanner that refuses a dark terminal's; `add` takes them only for a key it generates, not with
`--public-key`. Both refuse a pool by the CRD's CEL rules, and `add` a public key the pool already
holds too; the lengths and counts the CRD bounds are left to the API server. They and `secret`
refuse a Secret whose name is not the pool's `secretName`. The manifest is written back without its comments.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo deny --locked check licenses bans sources
```

CI runs the same on every pull request and every push to `main` and `release-*`: fmt, deny and
the notices once, clippy and the tests for each of the x86-64 and arm64 musl targets, and
`cargo audit`, which also runs weekly. The licenses a dependency may come with are the ones
[`deny.toml`](deny.toml) allows; [`about.toml`](about.toml) repeats them for the notices the image
carries, rendered through [`about.hbs`](about.hbs). Code style:
[docs/CODESTYLE.md](docs/CODESTYLE.md).

## Release

1. Run the Release PR workflow under Actions, with a version or none to take it from the commits
   since the last tag. It opens `chore: release vX.Y.Z`, which bumps `Cargo.toml` and
   `Cargo.lock` and regenerates `CHANGELOG.md`.
2. Merging that pull request builds `ghcr.io/slipmesh/roadwarriors:sha-<commit>`, tags it `vX.Y.Z`, tags
   the commit and creates a GitHub Release with both CRDs attached.

Every other push and pull request only checks; a pull request also builds the image and pushes
nothing.

## License

MIT or Apache-2.0, at your option - see [`LICENSE-MIT`](./LICENSE-MIT) and
[`LICENSE-APACHE`](./LICENSE-APACHE).

The image carries the licenses and notices of what is linked into the binary in
`/usr/share/licenses/roadwarriors/`: `THIRD-PARTY-NOTICES` for the crates, rendered with
[cargo-about](https://embarkstudios.github.io/cargo-about/) from [`about.toml`](about.toml) and
[`about.hbs`](about.hbs), and `COPYRIGHT-rust-std.html` and `COPYRIGHT-musl` for the Rust standard
library and the musl libc. Every pull request renders the first, so a dependency under a license
`about.toml` does not accept fails there.
