# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-24

### Breaking changes 💥

- Leave resource requests and limits to each deployment (#50)

### Build system 🛠️

- Update sliplib to v0.45.0 (#49)

### Tests ✅

- Keep one test per break and pin what none caught (#48)

## [0.3.3] - 2026-12-23

### Build system 🛠️

- Update sliplib to v0.43.0 (#45)
- Take sliplib v0.44.0's required peer name and allowed ips (#46)

## [0.3.2] - 2026-12-22

### Build system 🛠️

- Update rust crate serde to 1.0.230 (#36)
- Update pin-project-lite to 0.2.19 (#41)
- Update rust crate tokio to 1.55.0 (#42)
- Update sliplib to v0.42.1 (#31)

### CI/CD ⚙️

- Call the shared workflows from SvarogLab/.github v4.1.0 (#43)

## [0.3.1] - 2026-12-20

### Build system 🛠️

- Update sliplib to v0.40.0 (#38)
- Update sliplib to v0.41.0 (#39)

### Changed 🔧

- Take an address's host prefix from IpNet (#37)

## [0.3.0] - 2026-12-17

### Added ✨

- Mark every pool interface with the node's uplink mark (#32)
- Write the pool's decoys I1 to I5 into a client's config (#33)
- Drop a client's route once it has connected on another node of the pool (#34)

### Build system 🛠️

- Update sliplib to v0.36.1 (main) (#28)
- Update non-major (#30)

### CI/CD ⚙️

- Update dtolnay/rust-toolchain digest to e3de266 (#29)

## [0.2.1] - 2026-12-07

### Build system 🛠️

- Update sliplib to v0.31.0 (#4)
- Update sliplib to v0.32.0 (#21)
- Update sliplib to v0.36.0 (#22)
- Update non-major (#23)
- Update rust crate kube to 5.3.0 (#25)

### CI/CD ⚙️

- Move the shared workflows to v4.0.3 (#26)

### Fixed 🐛

- Convert run's error into main's (#24)

## [0.2.0] - 2026-11-30

### Added ✨

- Serve each client's last handshake and bytes on /metrics (#16)
- Apply the running pools' ACL as the nftables table inet roadwarriors (#18)

### Fixed 🐛

- Name slipmesh-rw in its own version line (#17)
- Say when the node gives no route protocol (#19)

## [0.1.0] - 2026-11-29

### Breaking changes 💥

- Hold each obfuscation field in a Secret key of its own, and print or edit a pool Secret with rw secret (#8)

### Added ✨

- Define the RoadwarriorPool and RoadwarriorGroup resources and print their CRDs (#2)
- Add the client tool rw, which adds and removes a pool's clients and prints their configs (#3)
- Check a pool against its node: networks, interface name and client addresses (#5)
- Render a node's ACL as one nftables table (#7)
- Generate a new pool Secret's obfuscation in rw secret, on sliplib v0.30.0 (#10)
- Plan a node's pools as the interfaces they run, and the stale ones of the prefix (#11)
- Run each pool that names the node as its interface, delete the stale ones and report status (#12)
- Keep each fresh client's routes through its pool's interface (#13)

### Build system 🛠️

- Release the client tool as slipmesh-rw for Linux beside the image and the manifests (#14)

### Documentation 📚

- Shorten the README (#9)

### Fixed 🐛

- Refuse a pool whose networks clash with another pool's (#6)

### Miscellaneous 🧹

- Start the repository
- Lay out the repository (#1)
