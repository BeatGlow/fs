FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    vsftpd openssl \
    && rm -rf /var/lib/apt/lists/*

# Self-signed certificate for 127.0.0.1 and localhost. make vsftpd-up
# copies ftp.crt out for the tests to trust.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -subj "/CN=fs-vsftpd" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
    -keyout /etc/ssl/private/ftp.key -out /etc/ssl/certs/ftp.crt \
    && chmod 600 /etc/ssl/private/ftp.key

RUN useradd -M -d /srv/export -s /bin/bash test && echo 'test:test' | chpasswd \
    && mkdir -p /var/run/vsftpd/empty /srv/export

COPY vsftpd.conf vsftpd-implicit.conf /etc/
COPY testtree.sh entrypoint.sh /
RUN chmod +x /entrypoint.sh /testtree.sh

EXPOSE 21 990 21100-21119
ENTRYPOINT ["/entrypoint.sh"]
