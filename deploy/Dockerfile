# Build both keyp servers and produce a slim runtime image.
#
#   docker build -f deploy/Dockerfile -t keyp-servers .
#   docker run --rm -p 7824:7824/udp -e KEYP_RELAY_BIND=0.0.0.0:7824     keyp-servers keyp-relay
#   docker run --rm -p 8443:8443/udp -e KEYP_DISCOVERY_BIND=0.0.0.0:8443 keyp-servers keyp-discovery
#
# Both endpoints are QUIC, i.e. UDP. The image ships both binaries; pick one with the run command.

FROM rust:slim AS builder
# rust-toolchain.toml pins the stable channel; the base image must provide Rust >= 1.96.
WORKDIR /src
COPY . .
RUN cargo build --release -p keyp-relay-server -p keyp-discovery-server

FROM debian:bookworm-slim AS runtime
COPY --from=builder /src/target/release/keyp-relay /usr/local/bin/keyp-relay
COPY --from=builder /src/target/release/keyp-discovery /usr/local/bin/keyp-discovery
# relay: UDP 7824 — discovery: UDP 8443 (QUIC)
EXPOSE 7824/udp
EXPOSE 8443/udp
USER nobody
CMD ["keyp-relay"]
