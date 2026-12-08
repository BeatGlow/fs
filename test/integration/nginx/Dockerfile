FROM nginx:1.27.0-bookworm

COPY nginx.conf /etc/nginx/nginx.conf
COPY entrypoint.sh /entrypoint.sh
COPY testtree.sh /testtree.sh
RUN chmod +x /entrypoint.sh /testtree.sh

EXPOSE 80

ENTRYPOINT ["/entrypoint.sh"]
