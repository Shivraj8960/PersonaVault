FROM rust:1-bookworm AS build
WORKDIR /build
COPY server/Cargo.toml server/Cargo.lock ./server/
COPY server/src/ ./server/src/
COPY server/migrations/ ./server/migrations/
COPY frontend/index.html frontend/styles.css frontend/config.js frontend/api.js frontend/profiles.js frontend/sharing.js frontend/backups.js frontend/app.js ./frontend/
RUN cargo build --manifest-path server/Cargo.toml --locked --release --bin personavault

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 personavault \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin personavault \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/personavault
COPY --from=build /build/server/target/release/personavault /usr/local/bin/personavault
ENV PERSONAVAULT_HOST=0.0.0.0 \
    PERSONAVAULT_PORT=8001 \
    PERSONAVAULT_DATABASE_PATH=/var/lib/personavault/persona.db \
    PERSONAVAULT_ENVIRONMENT=production \
    PERSONAVAULT_COOKIE_SECURE=true
USER 10001:10001
WORKDIR /var/lib/personavault
EXPOSE 8001
ENTRYPOINT ["/usr/local/bin/personavault"]
