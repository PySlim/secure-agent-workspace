#!/usr/bin/env bash
# Refreshes the Amazon RDS regional CA bundles shipped in the executor image (rds/<region>.pem + SHA256SUMS).
# They are public certificates, committed so image builds stay offline and every change shows up in review.
# Source: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html
# Requires: curl, openssl. Run from any directory; review the git diff before committing.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
BASE=https://truststore.pki.rds.amazonaws.com
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

curl -fsS --proto '=https' -o "$tmp/global.pem" "$BASE/global/global-bundle.pem"
# Regions come from the certificate subjects of the global bundle ("Amazon RDS <region> Root CA …").
regions=$(openssl crl2pkcs7 -nocrl -certfile "$tmp/global.pem" | openssl pkcs7 -print_certs -noout \
  | sed -n 's/^subject=.*CN *= *Amazon RDS \([a-z0-9-]*\) Root CA.*/\1/p' | sort -u)
[ -n "$regions" ] || { echo "no regions found in the global bundle" >&2; exit 1; }

mkdir -p "$tmp/rds"
for r in $regions; do
  [[ "$r" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || { echo "unexpected region name: $r" >&2; exit 1; }
  curl -fsS --proto '=https' -o "$tmp/rds/$r.pem" "$BASE/$r/$r-bundle.pem"
  n=$(grep -c 'BEGIN CERTIFICATE' "$tmp/rds/$r.pem")
  # only certificates, each one parseable, and within the executor's 64 KiB limit for a CA file
  if grep -v -e '^-----\(BEGIN\|END\) CERTIFICATE-----$' -e '^[A-Za-z0-9+/=]*$' "$tmp/rds/$r.pem" | grep -q .; then
    echo "$r: unexpected content" >&2; exit 1
  fi
  [ "$(openssl crl2pkcs7 -nocrl -certfile "$tmp/rds/$r.pem" | openssl pkcs7 -print_certs -noout | grep -c '^subject=')" = "$n" ] \
    || { echo "$r: a certificate does not parse" >&2; exit 1; }
  [ "$(stat -c %s "$tmp/rds/$r.pem")" -le 65536 ] || { echo "$r: bundle over 64 KiB" >&2; exit 1; }
done
rm -rf rds && mv "$tmp/rds" rds
( cd rds && sha256sum -- *.pem > SHA256SUMS )
echo "updated $(echo "$regions" | wc -w) regional bundles in $(pwd)/rds"
