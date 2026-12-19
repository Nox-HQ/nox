#!/usr/bin/env bash
# Writes a throwaway code-signing identity (a one-day CA and a leaf it
# issued) as a PKCS#12 file, for signing checks that must not hold the
# release's Developer ID key. quill, which signs the release, requires the
# full chain inside the p12, so the CA goes in beside the leaf.
#
# Usage: throwaway-signing-cert.sh OUT_P12 PASSWORD
set -euo pipefail
out=${1:?usage: throwaway-signing-cert.sh OUT_P12 PASSWORD}
pass=${2:?usage: throwaway-signing-cert.sh OUT_P12 PASSWORD}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/ca.cnf" <<'CNF'
[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=nox signing check CA (throwaway)
[ext]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CNF
cat > "$work/leaf.ext" <<'CNF'
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
authorityKeyIdentifier=keyid
subjectKeyIdentifier=hash
CNF

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$work/ca.cnf" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=nox signing check (throwaway)" \
  -keyout "$work/leaf.key" -out "$work/leaf.csr" 2>/dev/null
openssl x509 -req -days 1 -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -extfile "$work/leaf.ext" -out "$work/leaf.pem" 2>/dev/null
# OpenSSL 3 writes AES/PBKDF2 PKCS#12 by default, which quill's reader does
# not take; -legacy restores the classic encryption. LibreSSL (macOS's
# /usr/bin/openssl) has no -legacy flag and writes the classic form already.
if ! openssl pkcs12 -export -legacy -inkey "$work/leaf.key" -in "$work/leaf.pem" \
    -certfile "$work/ca.pem" -out "$out" -passout "pass:$pass" 2>/dev/null; then
  openssl pkcs12 -export -inkey "$work/leaf.key" -in "$work/leaf.pem" \
    -certfile "$work/ca.pem" -out "$out" -passout "pass:$pass"
fi
