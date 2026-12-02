# Multi-stage Dockerfile for OnTechnologyCo/mcp-slim stdio MCP server (Glama compatible)
FROM rust:1-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/mcp-slim /usr/local/bin/mcp-slim
ENTRYPOINT ["/usr/local/bin/mcp-slim", "serve"]
