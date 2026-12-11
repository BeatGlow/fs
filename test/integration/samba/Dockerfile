# Samba as a black-box SMB 2/3 test server for the smb package. Debian
# bookworm ships Samba 4.17, which speaks SMB 3.1.1 with AES-256 ciphers and
# AES-GMAC signing.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends samba samba-vfs-modules \
    && rm -rf /var/lib/apt/lists/*

# Test accounts: alice may use private and music, bob only public. These
# are throwaway test values, as for the SFTP server (test/test).
RUN useradd -M -s /usr/sbin/nologin alice && \
    (echo alice; echo alice) | smbpasswd -a -s alice && \
    useradd -M -s /usr/sbin/nologin bob && \
    (echo bob; echo bob) | smbpasswd -a -s bob

COPY smb.conf /etc/samba/smb.conf
COPY testtree.sh /testtree.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /testtree.sh && testparm -s /etc/samba/smb.conf >/dev/null

EXPOSE 445

ENTRYPOINT ["/entrypoint.sh"]
