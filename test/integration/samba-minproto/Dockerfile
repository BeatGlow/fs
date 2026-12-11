# The Samba test server with server min protocol raised, for the min
# protocol matrix of make integration-smb-min. It adds only a wrapper
# entrypoint to the image of test/integration/samba (make smb-up builds it).
FROM beatglow/fs-samba:latest

COPY entrypoint.sh /entrypoint-minproto.sh
RUN chmod +x /entrypoint-minproto.sh

ENTRYPOINT ["/entrypoint-minproto.sh"]
