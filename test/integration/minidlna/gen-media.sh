#!/bin/bash
# Writes the fixture the upnp integration tests expect, at image build time.
#
#   gen-media.sh <music dir> <staging dir>
#
# Every file is a tiny valid MP3: an ID3v2.3 tag padded to 1024 bytes, then
# MPEG-1 Layer III frames (128 kbit/s, 44.1 kHz, 417 bytes each) of silence.
# upnp/minidlna_integration_test.go relies on this layout:
#
#   <music dir>/Dupes/   album "Dupes" by "Test Artist"
#       01.mp3           title "Intro"           40 frames
#       02.mp3           title "Intro"           41 frames (a duplicate title)
#       03.mp3           title "AC/DC Medley"    40 frames (a "/" in a title)
#       04.mp3           title "Unique"          40 frames
#   <staging dir>/fresh_track.mp3   title "Fresh Track", album "Dupes", copied
#                    into <music dir>/Dupes while the rescan test runs
set -euo pipefail
export LC_ALL=C

music=${1:?music dir}
staging=${2:?staging dir}

# be32 N writes N as four big-endian bytes.
be32() {
	local n=$1
	# shellcheck disable=SC2059 # the inner printf builds the format
	printf "$(printf '\\x%02x\\x%02x\\x%02x\\x%02x' $(((n >> 24) & 255)) $(((n >> 16) & 255)) $(((n >> 8) & 255)) $((n & 255)))"
}

# syncsafe N writes N as four 7-bit bytes, the ID3v2 tag size format.
syncsafe() {
	local n=$1
	# shellcheck disable=SC2059 # the inner printf builds the format
	printf "$(printf '\\x%02x\\x%02x\\x%02x\\x%02x' $(((n >> 21) & 127)) $(((n >> 14) & 127)) $(((n >> 7) & 127)) $((n & 127)))"
}

# frame ID TEXT writes one ID3v2.3 text frame in ISO-8859-1.
frame() {
	printf '%s' "$1"
	be32 $((${#2} + 1))
	printf '\x00\x00\x00' # flags, then the encoding byte
	printf '%s' "$2"
}

# mp3 FILE TITLE ALBUM ARTIST TRACK FRAMES
mp3() {
	local file=$1 title=$2 album=$3 artist=$4 track=$5 frames=$6
	local body size i
	body=$(mktemp)
	{
		frame TIT2 "$title"
		frame TALB "$album"
		frame TPE1 "$artist"
		frame TRCK "$track"
	} >"$body"
	size=$(wc -c <"$body")
	{
		printf 'ID3\x03\x00\x00'
		syncsafe 1014
		cat "$body"
		head -c $((1014 - size)) /dev/zero
		for ((i = 0; i < frames; i++)); do
			printf '\xff\xfb\x90\x00'
			head -c 413 /dev/zero
		done
	} >"$file"
	rm -f "$body"
}

mkdir -p "$music/Dupes" "$staging"
mp3 "$music/Dupes/01.mp3" "Intro" "Dupes" "Test Artist" 1 40
mp3 "$music/Dupes/02.mp3" "Intro" "Dupes" "Test Artist" 2 41
mp3 "$music/Dupes/03.mp3" "AC/DC Medley" "Dupes" "Test Artist" 3 40
mp3 "$music/Dupes/04.mp3" "Unique" "Dupes" "Test Artist" 4 40
mp3 "$staging/fresh_track.mp3" "Fresh Track" "Dupes" "Test Artist" 5 40
