#!/usr/bin/env bash
# Record the directory listings that the HTTP integration containers serve as
# http/internal/index/testdata/real_*.* fixtures.
#
# Start the servers first:
#   make http-up webdav-up http-variants-up
# then run `make http-fixtures`, or this script. Each server is skipped when
# its URL is empty. URLs come from the environment (defaults below).
#
# The listings differ between runs only by file times, which mktree.sh and the
# testtree.sh generators fix for the variants; the older nginx and Apache
# containers stamp the time of the image build, so re-capturing those changes
# the "captured on" date and the times in TestRealServerFixtures.
set -euo pipefail

out_dir="$(cd "$(dirname "$0")/.." && pwd)/http/internal/index/testdata"

apache_url="${HTTP_TEST_APACHE_URL-http://127.0.0.1:20080/index/}"
nginx_json_url="${HTTP_TEST_NGINX_JSON_URL-http://127.0.0.1:20081/json/}"
nginx_xml_url="${HTTP_TEST_NGINX_XML_URL-http://127.0.0.1:20081/xml/}"
nginx_html_url="${HTTP_TEST_NGINX_HTML_URL-http://127.0.0.1:20081/html/}"
nginx_inexact_url="${HTTP_TEST_NGINX_INEXACT_URL-http://127.0.0.1:20085/pub/}"
caddy_url="${HTTP_TEST_CADDY_URL-http://127.0.0.1:20086/}"
python_url="${HTTP_TEST_PYTHON_URL-http://127.0.0.1:20087/}"
lighttpd_url="${HTTP_TEST_LIGHTTPD_URL-http://127.0.0.1:20088/}"
litespeed_url="${HTTP_TEST_LITESPEED_URL-http://127.0.0.1:20082/pub/}"

# capture URL ACCEPT FILE writes the body of URL to testdata/FILE. An empty
# URL skips it, and one that is not an absolute http(s) URL is an error, so a
# URL built from an empty base ("dir/") never reaches curl as a host name. The request is the one the client sends: identity encoding,
# the given Accept, no cookies, no proxy.
capture() {
	local url="$1" accept="$2" file="$3" tmp
	if [[ -z "$url" ]]; then
		echo "skip  $file (no URL)"
		return 0
	fi
	if [[ ! "$url" =~ ^https?://[^/] ]]; then
		echo "error $file: $url is not an absolute http(s) URL" >&2
		return 1
	fi
	tmp="$(mktemp)"
	if ! curl --silent --show-error --fail --noproxy '*' --max-time 30 \
		--header 'Accept-Encoding: identity' \
		--header "Accept: $accept" \
		--user-agent 'fs-capture' \
		--output "$tmp" "$url"; then
		rm -f "$tmp"
		echo "error $file: $url unreachable" >&2
		return 1
	fi
	mv "$tmp" "$out_dir/$file"
	echo "wrote $file ($(wc -c <"$out_dir/$file" | tr -d ' ') bytes) from $url"
}

capture "$apache_url" 'text/html' real_apache.html
capture "${apache_url:+${apache_url}dir/}" 'text/html' real_apache_dir.html
capture "$nginx_json_url" 'application/json' real_nginx.json
capture "$nginx_xml_url" 'text/xml' real_nginx.xml
capture "$nginx_html_url" 'text/html' real_nginx.html
capture "$nginx_inexact_url" 'text/html' real_nginx_inexact.html
capture "$caddy_url" 'text/html' real_caddy.html
capture "$caddy_url" 'application/json' real_caddy.json
capture "$python_url" 'text/html' real_python.html
capture "$lighttpd_url" 'text/html' real_lighttpd.html
capture "$litespeed_url" 'text/html' real_litespeed.html
capture "${litespeed_url:+${litespeed_url%pub/}odd/}" 'text/html' real_litespeed_odd.html
