# Build both keyp servers and produce a slim runtime image.
#
#   docker build -f deploy/Dockerfile -t keyp-servers .
#   HARDEN="--restart unless-stopped --user nobody --read-only --cap-drop=ALL \
#     --security-opt no-new-privileges --memory=512m --pids-limit=256 \
#     --log-opt max-size=10m --log-opt max-file=3"
#   docker run -d --name keyp-relay     $HARDEN -p 7824:7824/udp keyp-servers keyp-relay
#   docker run -d --name keyp-discovery $HARDEN -p 8443:8443/udp keyp-servers keyp-discovery
#
# Base images are pinned by digest; bump the digests deliberately to take base-image updates.
#
# Both endpoints are UDP (the relay speaks its own protocol, discovery speaks QUIC). The image
# ships both binaries; pick one with the run command.

# Builder and runtime are both Debian bookworm, so the binaries link against the glibc they run on.
FROM rust:slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS builder
# rust-toolchain.toml pins the stable channel; the base image must provide Rust >= 1.96.
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p keyp-relay-server -p keyp-discovery-server

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
COPY --from=builder /src/target/release/keyp-relay /usr/local/bin/keyp-relay
COPY --from=builder /src/target/release/keyp-discovery /usr/local/bin/keyp-discovery
# relay: UDP 7824 — discovery: UDP 8443 (QUIC)
EXPOSE 7824/udp
EXPOSE 8443/udp
USER nobody
CMD ["keyp-relay"]
