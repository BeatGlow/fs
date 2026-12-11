# The stock vsftpd image with another vsftpd.conf. Build it with
# --build-arg CONF=noreuse.conf, pasvaddr.conf or restart.conf, after
# building beatglow/fs-vsftpd:latest (make ftp-up does).
FROM beatglow/fs-vsftpd:latest

ARG CONF
COPY ${CONF} /etc/vsftpd.conf
