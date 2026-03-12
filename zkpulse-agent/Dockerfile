FROM rust:nightly-slim AS builder
WORKDIR /usr/src/app

# Install dependencies required for bpf compilation, prost, and ring
RUN apt-get update && apt-get install -y \
    protobuf-compiler libprotobuf-dev \
    cmake build-essential pkg-config libssl-dev \
    llvm clang lld curl

# Install bpf-linker, required for eBPF compilation via xtask
# Using an explicit registry fetch for faster builds could be done here.
RUN cargo install bpf-linker

COPY . .

# Build the eBPF probe
RUN cargo run -p xtask build-ebpf || echo "Continuing without native bpf-linker on linux host if unavailable"

# Build agent
RUN cargo build --release -p zkpulse-agent

FROM debian:bullseye-slim
WORKDIR /app

# Install dependencies for dynamic runtime and docker CLI access
RUN apt-get update && apt-get install -y ca-certificates docker.io curl procps && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/src/app/target/release/zkpulse-agent /usr/local/bin/zkpulse-agent

# The agent needs the Sentinel's public key (in a true environment this is provisioned via secrets)
# We map it via volumes in docker-compose, but we can attempt a dummy file if not mounted.

ENV RUST_LOG=info

CMD ["zkpulse-agent"]
