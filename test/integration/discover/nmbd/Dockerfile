FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends samba \
    && rm -rf /var/lib/apt/lists/*
COPY smb.conf /etc/samba/smb.conf
ENTRYPOINT ["nmbd", "-F", "--no-process-group", "-s", "/etc/samba/smb.conf", "--debug-stdout"]
