# SPDX-License-Identifier: Apache-2.0
# syntax=docker/dockerfile:1.7

FROM rust:1.88-bookworm AS base
WORKDIR /build
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
RUN ARCH="$(uname -m)" \
    && rustup target add "${ARCH}-unknown-linux-musl" \
    && cargo install cargo-chef --locked

FROM base AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM base AS builder
COPY --from=planner /build/recipe.json recipe.json
RUN ARCH="$(uname -m)" \
    && cargo chef cook --release --target "${ARCH}-unknown-linux-musl" --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN ARCH="$(uname -m)" \
    && cargo build --release --locked --target "${ARCH}-unknown-linux-musl" --bin kube-quarantine \
    && cp "target/${ARCH}-unknown-linux-musl/release/kube-quarantine" /usr/local/bin/kube-quarantine \
    && strip /usr/local/bin/kube-quarantine

FROM gcr.io/distroless/static-debian12:nonroot AS runtime
WORKDIR /
COPY --from=builder --chown=65532:65532 /usr/local/bin/kube-quarantine /usr/local/bin/kube-quarantine

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/kube-quarantine"]
CMD ["--config", "/etc/kube-quarantine/config.yaml"]
