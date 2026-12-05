# Packaging only - expects the binary already built for the image's arch and staged at
# target/<TARGETARCH>/release/, as CI does after
#   cargo build --release --target <arch>-unknown-linux-musl
# on a runner of that architecture. Not a `cargo build` inside this Dockerfile: a full rustc
# build segfaults under QEMU emulation for a non-native --platform.
#
# kube's rustls client reads CA certificates from the filesystem and has no bundle compiled in, so
# `FROM scratch` takes Alpine's one bundle file.
FROM alpine:3.25 AS certs
RUN apk add --no-cache ca-certificates

# The ACL is applied by a static `nft`. It is GPL and statically links LGPL and MIT code, so its
# licenses go with it.
FROM ghcr.io/slipmesh/talos-installer/nft:v1.15.0-beta.0-sm.7 AS nft

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=nft /nft /nft
COPY --from=nft /licenses /usr/share/licenses/nft
ARG TARGETARCH
COPY target/${TARGETARCH}/release/roadwarriors /roadwarriors
ENTRYPOINT ["/roadwarriors"]
