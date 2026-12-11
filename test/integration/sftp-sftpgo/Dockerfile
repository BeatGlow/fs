# SFTPGo as a black-box, non-OpenSSH SFTP test server.
# Build with the test/integration directory as the context, so the shared
# test tree script and the test key are reused:
#
#   docker build -f test/integration/sftp-sftpgo/Dockerfile test/integration
FROM drakkan/sftpgo:v2.6.6

USER root

COPY sftp/testtree.sh /testtree.sh
COPY sftp/keys/test_ed25519.pub /tmp/test_ed25519.pub
COPY sftp-sftpgo/data.json.in /tmp/data.json.in

# The initial data file holds the test user with its password and the test
# key. SFTPGo hashes the plain password when it loads the file.
RUN sed "s|@PUBKEY@|$(cat /tmp/test_ed25519.pub)|" /tmp/data.json.in > /etc/sftpgo/data.json && \
    chmod 644 /etc/sftpgo/data.json && \
    rm /tmp/test_ed25519.pub /tmp/data.json.in

# The shared test tree is the user's home directory, which is the root of
# the SFTP namespace.
RUN mkdir -p /srv/sftpgo/export && \
    bash /testtree.sh /srv/sftpgo/export && \
    chown -R sftpgo:sftpgo /srv/sftpgo/export

USER sftpgo

ENV SFTPGO_LOADDATA_FROM=/etc/sftpgo/data.json \
    SFTPGO_SFTPD__BINDINGS__0__PORT=2022 \
    SFTPGO_FTPD__BINDINGS__0__PORT=0 \
    SFTPGO_WEBDAVD__BINDINGS__0__PORT=0 \
    SFTPGO_HTTPD__BINDINGS__0__PORT=0

EXPOSE 2022
