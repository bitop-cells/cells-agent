#!/usr/bin/env bash
# Stage a new link, without changing routing or starting any service.
# Export host.pub only. The offline operator verifies its SHA-256 independently.
set -euo pipefail
umask 077
home="$HOME/.config/bitop-cells"
stage="$home/enrollment"
[[ $EUID -ne 0 && ! -e "$home/link" && ! -L "$home/link" ]]
case ${1:-} in
key)
    mkdir -p "$home"
    mkdir -m700 "$stage"
    openssl genpkey -algorithm ED25519 -outform DER -out "$stage/key.der"
    openssl pkey -inform DER -in "$stage/key.der" -pubout -outform DER -out "$stage/host.pub"
    sha256sum "$stage/host.pub"
    ;;
activate)
    # The operator provides a public-only HOST folder and its authenticated
    # digest via an independent channel. No tokens and no private-key imports.
    bundle=${2:?host bundle}
    endpoint=${3:?gateway address:port}
    expected=${4:?verified SHA-256 of concatenated public files}
    [[ "$endpoint" =~ ^[a-zA-Z0-9.-]+:[0-9]{1,5}$ ]]
    [[ "$expected" =~ ^[a-f0-9]{64}$ ]]
    [[ -f "$stage/key.der" && ! -L "$stage/key.der" && -O "$stage/key.der" ]]
    for f in ca.der cert.der server.der rotation.json;do
        test -f "$bundle/$f"
        install -m600 "$bundle/$f" "$stage/$f"
    done
    actual=$(cd "$stage"; python3 - <<'PY'
import hashlib, pathlib
print(hashlib.sha256(b''.join(pathlib.Path(f).read_bytes() for f in
      ('ca.der','cert.der','server.der','rotation.json'))).hexdigest())
PY
)
    [[ "$actual" == "$expected" ]]
    cmp <(openssl x509 -inform DER -in "$stage/cert.der" -pubkey -noout) \
        <(openssl pkey -inform DER -in "$stage/key.der" -pubout)
    openssl verify -purpose sslclient -CAfile <(openssl x509 -inform DER -in "$stage/ca.der") \
        <(openssl x509 -inform DER -in "$stage/cert.der")
    openssl verify -purpose sslserver -verify_hostname controller.cells.internal \
        -CAfile <(openssl x509 -inform DER -in "$stage/ca.der") \
        <(openssl x509 -inform DER -in "$stage/server.der")
    printf '%s\n' "$endpoint" >"$stage/endpoint"
    mv -Tn "$stage" "$home/link"
    test ! -d "$stage"
    echo "Link installed. Configure the service destination allowlist before enabling."
    ;;
*) echo "Use key | activate BUNDLE ENDPOINT VERIFIED_DIGEST" >&2; exit 2 ;;
esac
