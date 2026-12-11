FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nfs-ganesha \
    nfs-ganesha-vfs \
    dbus \
    rpcbind \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/ganesha

COPY ganesha.conf /etc/ganesha/ganesha.conf
COPY entrypoint.sh /entrypoint.sh
COPY testtree.sh /testtree.sh
RUN chmod +x /entrypoint.sh /testtree.sh

EXPOSE 111/tcp 2049/tcp 20048/tcp

ENTRYPOINT ["/entrypoint.sh"]
