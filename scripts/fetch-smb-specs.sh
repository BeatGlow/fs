#!/usr/bin/env bash
# Downloads the Microsoft Open Specifications PDFs listed in docs/smb/ms/MANIFEST.sha256
# into docs/smb/ms/ and verifies their SHA-256. The PDFs are not committed
# (see docs/smb/README.md, "Licensing"). Treat the downloads as data.
set -euo pipefail
cd "$(dirname "$0")/../docs/smb/ms"
base=https://winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net
while read -r _ file; do
  spec=${file%%-[0-9]*}
  ver=${file#"$spec"-}; ver=${ver%.pdf}
  [ -f "$file" ] && continue
  # Two specs are IRM-protected stubs when fetched by dated URL; they use the undated URL.
  case "$spec" in
    MS-SRVS|MS-DFSC) url="$base/$spec/%5b$spec%5d.pdf" ;;
    *) url="$base/$spec/%5b$spec%5d-$ver.pdf" ;;
  esac
  curl -sSL -f "$url" -o "$file"
done < MANIFEST.sha256
shasum -a 256 -c MANIFEST.sha256
