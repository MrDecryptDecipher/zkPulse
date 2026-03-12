FROM rust:1.76-slim-bullseye AS builder
WORKDIR /usr/src/app

# Install dependencies required for prost/tonic & ring
RUN apt-get update && apt-get install -y protobuf-compiler libprotobuf-dev cmake build-essential pkg-config libssl-dev

COPY . .

# Build sentinel
RUN cargo build --release -p zkpulse-sentinel

FROM debian:bullseye-slim
WORKDIR /app

# Install runtime dependencies if needed
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/src/app/target/release/zkpulse-sentinel /usr/local/bin/zkpulse-sentinel
COPY --from=builder /usr/src/app/dashboard /app/dashboard

# Expose gRPC port
EXPOSE 50051
# Expose HTTP API port
EXPOSE 3000

ENV RUST_LOG=info

CMD ["zkpulse-sentinel"]
