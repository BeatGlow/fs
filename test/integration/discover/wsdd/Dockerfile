FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends wsdd \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["wsdd", "-4", "-i", "eth0", "-n", "FAKESMB", "-w", "HOME"]
