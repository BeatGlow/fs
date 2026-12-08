#!/usr/bin/env bash
# Fetch the UPnP specifications into docs/upnp and verify them against
# docs/upnp/SHA256SUMS. The documents cannot be redistributed, so they are not
# committed. Run from anywhere; requires curl, unzip and shasum.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)/docs/upnp"
mkdir -p "$root"/{da,av,schemas,soap}
get() { # url dest
  [ -f "$root/$2" ] || curl -fsSL --retry 3 -o "$root/$2" "$1"
}
ocf=https://openconnectivity.org/upnp-specs
get "$ocf/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf" da/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf
get https://upnp.org/specs/arch/UPnP-arch-DeviceArchitecture-v1.1.pdf da/UPnP-arch-DeviceArchitecture-v1.1.pdf
get https://upnp.org/specs/arch/UPnPDA10_20000613.pdf da/UPnPDA10_20000613.pdf
get https://www.w3.org/TR/2000/NOTE-SOAP-20000508/ soap/NOTE-SOAP-20000508.html

# The AV documents and schemas only ship inside the OCF resource bundle (~69 MB).
need=0
for f in av/UPnP-av-ContentDirectory-v4-Service-20150630.pdf schemas/UPnP-av-SchemaFiles-20150630.zip; do
  [ -f "$root/$f" ] || need=1
done
if [ "$need" = 1 ]; then
  tmp="$(mktemp -d)"
  trap 'rm -r "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/bundle.zip" "$ocf/upnpresources.zip"
  unzip -q "$tmp/bundle.zip" 'standardizeddcps/MediaServer_4 and  MediaRenderer_3/*' -d "$tmp/x"
  src="$tmp/x/standardizeddcps/MediaServer_4 and  MediaRenderer_3"
  for f in MediaServer-v4-Device-20130331 ContentDirectory-v4-Service-20150630 \
           ConnectionManager-v3-Service-20130331 AVArchitecture-v2-20130331 \
           AVDataStructureTemplate-v1-20130331; do
    cp "$src/UPnP-av-$f.pdf" "$root/av/"
  done
  cp "$src"/UPnP-av-SchemaFiles-20150630.zip "$src"/UPnP-av-TestFiles-20150630.zip "$root/schemas/"
fi
(cd "$root/schemas" && mkdir -p xsd ex &&
  unzip -q -o UPnP-av-SchemaFiles-20150630.zip -d xsd &&
  unzip -q -o UPnP-av-TestFiles-20150630.zip -d ex)
# draft-leach-uuids-guids-00 (UDN format) is not required; skip it in the check.
(cd "$root" && grep -v draft-leach SHA256SUMS | shasum -a 256 -c -)
