# Multi-stage static musl build producing a tiny zero-DB diagnostic container.
FROM rust:1.95-alpine AS builder
RUN apk add --no-cache musl-dev cmake make perl gcc g++ nasm
WORKDIR /src
COPY . .
RUN cargo build --release -p xo-echod --target x86_64-unknown-linux-musl

FROM scratch
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/xo-echod /xo-echod
EXPOSE 8443/tcp 3478/udp 3479/udp
ENTRYPOINT ["/xo-echod"]
