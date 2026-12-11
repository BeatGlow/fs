# ProFTPD with mod_sftp as a black-box, non-OpenSSH SFTP test server.
# Build with the test/integration directory as the context, so the shared
# test tree script and the test key are reused:
#
#   docker build -f test/integration/sftp-proftpd/Dockerfile test/integration
FROM debian:bookworm-slim

ENV LANG=C.UTF-8

# proftpd-mod-crypto provides mod_sftp. openssh-client is only here for
# ssh-keygen, which makes the host keys and converts the test public key to
# the RFC 4716 form that SFTPAuthorizedUserKeys reads. No OpenSSH server runs.
RUN apt-get update && apt-get install -y --no-install-recommends \
    proftpd-basic \
    proftpd-mod-crypto \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Host keys: RSA and ECDSA in PEM form, Ed25519 in OpenSSH form, which is
# the only one mod_sftp reads for it. The host key tests plant an Ed25519
# key, so the server must offer one.
RUN mkdir -p /etc/proftpd/sftp /var/log/proftpd && \
    ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -f /etc/proftpd/sftp/host_rsa && \
    ssh-keygen -q -t ecdsa -b 256 -m PEM -N '' -f /etc/proftpd/sftp/host_ecdsa && \
    ssh-keygen -q -t ed25519 -N '' -f /etc/proftpd/sftp/host_ed25519 && \
    chmod 600 /etc/proftpd/sftp/host_rsa /etc/proftpd/sftp/host_ecdsa /etc/proftpd/sftp/host_ed25519

# Test user with a password and the test key.
RUN useradd -m -s /bin/bash test && \
    echo 'test:test' | chpasswd -c SHA512

COPY sftp/keys/test_ed25519.pub /tmp/test_ed25519.pub
RUN mkdir -p /etc/proftpd/authorized_keys && \
    ssh-keygen -e -f /tmp/test_ed25519.pub > /etc/proftpd/authorized_keys/test && \
    rm /tmp/test_ed25519.pub

# The shared test tree, owned by the test user.
COPY sftp/testtree.sh /testtree.sh
RUN mkdir -p /home/test/export && \
    bash /testtree.sh /home/test/export && \
    chown -R test:test /home/test/export

COPY sftp-proftpd/proftpd.conf /etc/proftpd/sftp.conf
RUN mkdir -p /run/proftpd /var/log/proftpd

EXPOSE 2222

CMD ["/usr/sbin/proftpd", "--nodaemon", "--config", "/etc/proftpd/sftp.conf"]
