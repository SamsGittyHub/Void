# The Void relay on Railway (D-049): void-relayd behind a Tor onion service,
# in one container. Only the relay is built — no Arti, no app code.
#
# The onion key, Tor's state and the relay's snapshot live on the volume
# mounted at /data, so the address (the relay's identity, which the apps are
# built with) and whatever is waiting to be collected survive redeploys.

FROM rust:1.95.0-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p void-cli --bin void-relayd

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends tor ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin void
# The entrypoint starts as root only to hand /data to the two users that run
# things: Tor as debian-tor (made by the tor package), the relay as void.
COPY --from=build /src/target/release/void-relayd /usr/local/bin/void-relayd
COPY deploy/relay/entrypoint.sh /usr/local/bin/void-relay-entrypoint
RUN chmod 0755 /usr/local/bin/void-relay-entrypoint
ENV VOID_DATA_DIR=/data
ENTRYPOINT ["/usr/local/bin/void-relay-entrypoint"]
