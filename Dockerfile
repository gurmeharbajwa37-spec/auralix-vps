# Auralix VPS - multi-stage build (pure Rust, no Python/Node).
FROM rust:1.82-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs \
    && cargo build --release && rm -rf src target/release/deps/auralix*
COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 auralix
WORKDIR /data
COPY --from=builder /build/target/release/auralix-vps /usr/local/bin/auralix-vps
USER auralix
ENV AURALIX_DATABASE_URL=sqlite:///data/auralix.db
ENTRYPOINT ["/usr/local/bin/auralix-vps"]
