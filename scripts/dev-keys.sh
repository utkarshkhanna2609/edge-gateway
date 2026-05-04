#!/usr/bin/env bash
# Fetches the JWT public key from a running identity-service and writes it
# to ./keys/jwt.pub in PEM format. Falls back to copying from a sibling repo
# if it exists locally.
set -euo pipefail

DEST="${1:-./keys/jwt.pub}"
mkdir -p "$(dirname "$DEST")"

if [[ -f "../identity-service/keys/jwt.pub" ]]; then
  cp "../identity-service/keys/jwt.pub" "$DEST"
  echo "copied from ../identity-service/keys/jwt.pub"
  exit 0
fi

URL="${IDENTITY_SERVICE_URL:-http://localhost:4001}/.well-known/jwks.json"
echo "fetching $URL ..."
curl -fsS "$URL" \
  | python3 -c 'import sys,json,base64
j=json.load(sys.stdin)["keys"][0]
def b64(x): return base64.urlsafe_b64decode(x+"=="*(-len(x)%4))
n=b64(j["n"]); e=b64(j["e"])
import struct
def asn1_int(b):
    if b[0]&0x80: b=b"\x00"+b
    return b"\x02"+bytes([len(b)])+b
seq=asn1_int(n)+asn1_int(e)
spki=b"\x30\x82"+struct.pack(">H",len(seq)+4)+b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x82"+struct.pack(">H",len(seq)+1)+b"\x00\x30\x82"+struct.pack(">H",len(seq))+seq
import textwrap
print("-----BEGIN PUBLIC KEY-----")
print(textwrap.fill(base64.b64encode(spki).decode(),64))
print("-----END PUBLIC KEY-----")' > "$DEST"
echo "wrote $DEST"
