# The Apache WebDAV test image with an entrypoint that builds the tree once.
# The stock entrypoint rebuilds it on every start, which changes the ETag of
# every file and would make a read that resumes after `docker restart` fail
# with ErrChanged for a reason that has nothing to do with the client.
# Build beatglow/fs-apache-webdav:latest first (make webdav-up does).
FROM beatglow/fs-apache-webdav:latest

COPY entrypoint.sh /restart-entrypoint.sh
RUN chmod +x /restart-entrypoint.sh

ENTRYPOINT ["/restart-entrypoint.sh"]
