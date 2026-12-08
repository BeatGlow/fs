FROM httpd:2.4.61-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    apache2-utils \
    && rm -rf /var/lib/apt/lists/*

COPY httpd.conf /usr/local/apache2/conf/httpd.conf
COPY entrypoint.sh /entrypoint.sh
COPY testtree.sh /testtree.sh
RUN chmod +x /entrypoint.sh /testtree.sh

RUN htpasswd -cb /usr/local/apache2/conf/basic.passwd test test
# htdigest only reads the password interactively, so write the entry directly:
# user:realm:MD5(user:realm:password)
RUN printf 'test:WebDAV Digest Auth:%s\n' "$(printf 'test:WebDAV Digest Auth:test' | md5sum | cut -d' ' -f1)" > /usr/local/apache2/conf/digest.passwd

EXPOSE 80

ENTRYPOINT ["/entrypoint.sh"]
