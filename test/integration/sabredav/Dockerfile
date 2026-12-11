# SabreDAV 4.7.0 (BSD-3-Clause) on the PHP built-in web server, serving a
# small generated tree. Its PROPFIND replies differ from Apache mod_dav's, which is
# what webdav/sabredav_integration_test.go checks.
FROM php:8.3-cli-bookworm

COPY --from=composer:2.8 /usr/bin/composer /usr/local/bin/composer

# Composer unpacks dist archives with unzip; the PHP image has neither unzip
# nor the zip extension.
RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN COMPOSER_ALLOW_SUPERUSER=1 composer require --no-interaction --no-progress --prefer-dist sabre/dav:4.7.0 \
    && rm -rf /root/.composer /root/.cache

COPY server.php /app/server.php
COPY tree.sh /tree.sh
RUN chmod +x /tree.sh && /tree.sh /srv/tree

# The built-in server is single-threaded unless it is given workers.
ENV PHP_CLI_SERVER_WORKERS=8
EXPOSE 80

CMD ["php", "-S", "0.0.0.0:80", "-t", "/app", "/app/server.php"]
