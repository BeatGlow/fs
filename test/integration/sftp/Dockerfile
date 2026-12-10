FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    && rm -rf /var/lib/apt/lists/*

# Generate host keys at build time for reproducibility
RUN mkdir -p /etc/ssh && \
    ssh-keygen -A

# Create test user
RUN useradd -m -s /bin/bash test && \
    echo 'test:test' | chpasswd

# Set up authorized_keys for the test user
RUN mkdir -p /home/test/.ssh && \
    chmod 700 /home/test/.ssh

COPY keys/test_ed25519.pub /home/test/.ssh/authorized_keys
RUN chmod 600 /home/test/.ssh/authorized_keys && \
    chown -R test:test /home/test/.ssh

# Copy sshd_config
COPY sshd_config /etc/ssh/sshd_config
RUN chmod 644 /etc/ssh/sshd_config

# Copy test tree script and entrypoint
COPY testtree.sh /testtree.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /testtree.sh

EXPOSE 22

ENTRYPOINT ["/entrypoint.sh"]
