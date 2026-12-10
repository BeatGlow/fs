FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    pure-ftpd openssl \
    && rm -rf /var/lib/apt/lists/*

# Self-signed certificate for 127.0.0.1 and localhost, key and certificate
# in the one file pure-ftpd reads. make pureftpd-up copies ftp.crt out.
RUN mkdir -p /etc/ssl/private && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=fs-pureftpd" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
    -keyout /tmp/ftp.key -out /etc/ssl/certs/ftp.crt \
    && cat /tmp/ftp.key /etc/ssl/certs/ftp.crt > /etc/ssl/private/pure-ftpd.pem \
    && chmod 600 /etc/ssl/private/pure-ftpd.pem && rm /tmp/ftp.key

# The ftp user's home is the anonymous root; test logs in with a password.
RUN mkdir -p /srv/export \
    && (id ftp >/dev/null 2>&1 && usermod -d /srv/export ftp || useradd -M -d /srv/export -s /usr/sbin/nologin ftp) \
    && useradd -M -d /srv/export -s /bin/bash test && echo 'test:test' | chpasswd

COPY testtree.sh entrypoint.sh /
RUN chmod +x /entrypoint.sh /testtree.sh

EXPOSE 21 21200-21209
ENTRYPOINT ["/entrypoint.sh"]
