FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends avahi-daemon \
    && rm -rf /var/lib/apt/lists/*
COPY avahi-daemon.conf /etc/avahi/avahi-daemon.conf
COPY hosts /etc/avahi/hosts
COPY services/ /etc/avahi/services/
ENTRYPOINT ["avahi-daemon", "--no-drop-root", "--no-chroot"]
