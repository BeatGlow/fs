#!/usr/bin/env bash
# Record lighttpd directory listings as
# http/internal/index/testdata/real_lighttpd_*.{html,json} fixtures: Debian
# the lighttpd of Debian 11 to 13, Ubuntu 20.04 to 26.04 and Alpine 3.23, with the listing
# options people turn on. It runs throwaway containers named fs-lighttpdcap-*
# on 127.0.0.1:20310 and removes them when it ends. Needs Docker and curl.
#
# real_lighttpd.html is not recorded here: scripts/capture-http-fixtures.sh
# takes it from the fs-lighttpd variant.
set -euo pipefail

out_dir="$(cd "$(dirname "$0")/.." && pwd)/http/internal/index/testdata"
port=20310
name=fs-lighttpdcap-run
work="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# The tree the fixtures list. Sizes sit on both sides of lighttpd's rounding
# steps, and huge.bin (sparse) is over 1 GiB.
cat >"$work/tree.sh" <<'EOF'
#!/bin/sh
set -eu
TZ=UTC
export TZ
pub=/srv/www/pub
mkdir -p "$pub/sub dir" "$pub/empty" "$pub/a&b #1 +%" "$pub/notes"
cd "$pub"
for n in 'with space.txt' '100%.txt' 'a+b.txt' 'hash#1.txt' 'a&b.txt' 'say "hi".txt' \
	"it's.txt" '<tag>.txt' 'q?.txt' 'a:b.txt' 'ünïcödé.txt' '日本.mp3' '🎵.mp3' .hidden \
	' lead.txt' 'trail.txt ' '%41.txt' 'amp&amp;.txt' "$(printf 'nel\302\205.txt')"; do
	echo x >"./$n"
done
for f in zero:0 one:1 under1k:1023 mid:1536 under1m:1048575 five:5242880 huge:1288490189; do
	truncate -s "${f#*:}" "${f%:*}.bin"
done
echo x >'sub dir/inner.txt'
# notes/ holds only a header and a readme, each with a link in it.
echo 'Header <a href="header-link.txt">link</a>' >notes/HEADER.txt
echo '<table><tr><td class="n"><a href="readme-link.txt">link</a></td></tr></table>' >notes/README.txt
find . -type f -exec touch -t 202401031001.02 {} +
find . -type d -exec touch -t 202401031000.00 {} +
EOF

# version:image:installer. Debian and Ubuntu releases ship these; Alpine 3.23
# has the newest 1.4.x.
versions=(
	1.4.55:ubuntu:20.04:apt 1.4.59:debian:bullseye-slim:apt 1.4.63:ubuntu:22.04:apt
	1.4.69:debian:bookworm-slim:apt 1.4.74:ubuntu:24.04:apt 1.4.79:debian:trixie-slim:apt
	1.4.82:ubuntu:26.04:apt 1.4.85:alpine:3.23:apk
)
for entry in "${versions[@]}"; do
	v="${entry%%:*}" rest="${entry#*:}"
	if [[ "$rest" == *:apk ]]; then
		printf 'FROM %s\nRUN apk add --no-cache lighttpd\n' "${rest%:apk}" >"$work/Dockerfile.$v"
	elif [[ "$v" == 1.4.59 ]]; then
		# Debian 11 has left the main mirrors.
		printf 'FROM %s\nRUN printf "deb http://archive.debian.org/debian bullseye main\\ndeb http://archive.debian.org/debian-security bullseye-security main\\n" >/etc/apt/sources.list && rm -f /etc/apt/sources.list.d/* && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends lighttpd && rm -rf /var/lib/apt/lists/*\n' "${rest%:apt}" >"$work/Dockerfile.$v"
	else
		printf 'FROM %s\nRUN apt-get update && apt-get install -y --no-install-recommends lighttpd && rm -rf /var/lib/apt/lists/*\n' "${rest%:apt}" >"$work/Dockerfile.$v"
	fi
done

# serve VERSION OPTIONS starts lighttpd VERSION with the extra config lines.
serve() {
	docker rm -f "$name" >/dev/null 2>&1 || true
	cat >"$work/lighttpd.conf" <<EOF
server.document-root = "/srv/www"
server.port          = $port
server.modules       = ( "mod_dirlisting", "mod_staticfile" )
dir-listing.activate = "enable"
mimetype.assign      = ( ".txt" => "text/plain", ".mp3" => "audio/mpeg", "" => "application/octet-stream" )
$2
EOF
	docker create --name "$name" -p "127.0.0.1:$port:$port" "fs-lighttpdcap-$1" \
		sh -c 'sh /tree.sh && exec lighttpd -D -f /lighttpd.conf' >/dev/null
	docker cp "$work/tree.sh" "$name:/tree.sh" >/dev/null
	docker cp "$work/lighttpd.conf" "$name:/lighttpd.conf" >/dev/null
	docker start "$name" >/dev/null
	for _ in $(seq 1 60); do
		curl --silent --fail --noproxy '*' --output /dev/null "http://127.0.0.1:$port/pub/" && return 0
		sleep 0.5
	done
	docker logs "$name" >&2
	return 1
}

# capture PATH FILE writes the body of PATH to testdata/FILE.
capture() {
	curl --silent --show-error --fail --noproxy '*' --max-time 30 \
		--header 'Accept-Encoding: identity' --user-agent 'fs-capture' \
		--output "$out_dir/$2" "http://127.0.0.1:$port$1"
	echo "wrote $2 ($(wc -c <"$out_dir/$2" | tr -d ' ') bytes)"
}

utf8='dir-listing.encoding = "utf-8"'
for entry in "${versions[@]}"; do
	v="${entry%%:*}"
	docker build --quiet --tag "fs-lighttpdcap-$v" --file "$work/Dockerfile.$v" "$work" >/dev/null

	serve "$v" "$utf8"
	capture /pub/ "real_lighttpd_$v.html"
	capture /pub/empty/ "real_lighttpd_empty_$v.html"
	# ?json: 1.4.69 and earlier answer with HTML, 1.4.74 with "{[...]}", which
	# is not JSON.
	case "$v" in 1.4.74|1.4.79|1.4.82|1.4.85) capture '/pub/?json' "real_lighttpd_$v.json" ;; esac

	# The option fixtures come from the oldest and the newest of the versions
	# that differ in the page they write.
	case "$v" in 1.4.69|1.4.85) ;; *) continue ;; esac

	# No dir-listing.encoding, dot files shown, external CSS and JavaScript.
	serve "$v" 'dir-listing.hide-dotfiles = "disable"
dir-listing.external-css = "/style.css"
dir-listing.external-js = "/sort.js"
dir-listing.sort = "enable"'
	capture /pub/ "real_lighttpd_options_$v.html"

	# Header and readme shown as escaped text.
	serve "$v" "$utf8
dir-listing.show-header = \"enable\"
dir-listing.show-readme = \"enable\""
	capture /pub/notes/ "real_lighttpd_readme_$v.html"

	# Header and readme sent as HTML, their files hidden: the listing is empty,
	# and every link on the page comes from them.
	serve "$v" "$utf8
dir-listing.show-header = \"enable\"
dir-listing.show-readme = \"enable\"
dir-listing.encode-header = \"disable\"
dir-listing.encode-readme = \"disable\"
dir-listing.hide-header-file = \"enable\"
dir-listing.hide-readme-file = \"enable\""
	capture /pub/notes/ "real_lighttpd_rawreadme_$v.html"
done
