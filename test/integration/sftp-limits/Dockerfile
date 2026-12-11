# sshd that serves SFTP with the external sftp-server binary and flags,
# instead of internal-sftp. Built on top of the fs-sftp image (make sftp-up
# builds it first), which supplies the host keys, the test user, its keys and
# the test tree.
FROM beatglow/fs-sftp:latest

COPY sshd_config /etc/ssh/sshd_config

# Fail the build if the request name in sshd_config is not one this
# sftp-server knows, or if sshd rejects the file.
RUN /usr/lib/openssh/sftp-server -Q requests | grep -qx limits \
    && mkdir -p /run/sshd \
    && /usr/sbin/sshd -t
