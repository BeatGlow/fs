# MiniDLNA with a small generated music library, for the upnp integration
# tests. Like test/integration/discover/minidlna, but the media is made by
# gen-media.sh: one album with a duplicate title and a title with a "/".
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends minidlna \
    && rm -rf /var/lib/apt/lists/*
COPY gen-media.sh /usr/local/bin/gen-media.sh
RUN mkdir -p /media/Music /var/cache/minidlna /opt/extra \
    && /usr/local/bin/gen-media.sh /media/Music /opt/extra
COPY minidlna.conf /etc/minidlna.conf
EXPOSE 8200
ENTRYPOINT ["minidlnad", "-d", "-S", "-f", "/etc/minidlna.conf", "-P", "/tmp/minidlna.pid"]
