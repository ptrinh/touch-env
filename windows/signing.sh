# Signing with Azure Trusted Signing, shared by windows/release.sh (the exes) and windows/sign-msi.sh (the MSIs).
# Sourced, not run. Needs $WIN (this folder). signing_setup checks the tools, loads the target from the environment
# or the git-ignored windows/signing.local.env and checks the Microsoft root; sign <file> signs (Authenticode, RFC 3161
# timestamp) and verify <file> reads the signature back off the bytes, failing closed. See release.sh for the variables
# and the token (az login, or AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET). Nothing secret is written to
# disk or printed.

ROOTPEM="$WIN/microsoft-identity-verification-root-2020.pem"
ROOT_SHA256="53:67:F2:0C:7A:DE:0E:2B:CA:79:09:15:05:6D:08:6B:72:0C:33:C1:FA:2A:26:61:AC:F7:87:E3:29:2E:12:70"

signing_setup() {
  local t v got
  need() { command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1" >&2; exit 1; }; }
  for t in jsign osslsigncode openssl; do need "$t"; done
  if [ -f "$WIN/signing.local.env" ]; then
    # shellcheck disable=SC1091
    set -a; . "$WIN/signing.local.env"; set +a
  fi
  for v in TOUCHENV_SIGN_ENDPOINT TOUCHENV_SIGN_ACCOUNT TOUCHENV_SIGN_PROFILE TOUCHENV_EXPECTED_PUBLISHER; do
    [ -n "${!v:-}" ] || { echo "signing target not configured: $v (environment or windows/signing.local.env)" >&2; exit 1; }
  done
  got="$(openssl x509 -in "$ROOTPEM" -noout -fingerprint -sha256 | sed 's/^.*=//')"
  [ "$got" = "$ROOT_SHA256" ] || { echo "$ROOTPEM is not the Microsoft Identity Verification root (fingerprint $got)" >&2; exit 1; }
}

signing_token() {
  if [ -n "${AZURE_TENANT_ID:-}" ] && [ -n "${AZURE_CLIENT_ID:-}" ] && [ -n "${AZURE_CLIENT_SECRET:-}" ]; then
    curl -fsS -X POST "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token" \
      -d "client_id=${AZURE_CLIENT_ID}" -d "client_secret=${AZURE_CLIENT_SECRET}" \
      -d "scope=https://codesigning.azure.net/.default" -d "grant_type=client_credentials" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
    return
  fi
  command -v az >/dev/null 2>&1 || return 1
  az account get-access-token --scope https://codesigning.azure.net/.default --query accessToken -o tsv 2>/dev/null
}

TOKEN=""
sign() {  # sign <file>
  if [ -z "$TOKEN" ]; then
    TOKEN="$(signing_token)" || TOKEN=""
    [ -n "$TOKEN" ] || { echo "no Azure signing token: run 'az login', or set AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET" >&2; exit 1; }
  fi
  jsign --storetype TRUSTEDSIGNING --keystore "$TOUCHENV_SIGN_ENDPOINT" --storepass "$TOKEN" \
    --alias "$TOUCHENV_SIGN_ACCOUNT/$TOUCHENV_SIGN_PROFILE" \
    --name "touchenv" --url https://github.com/ptrinh/touch-env \
    --tsaurl http://timestamp.acs.microsoft.com/ --tsmode RFC3161 "$1" >/dev/null \
    || { echo "signing failed: $1" >&2; exit 1; }
}

verify() {  # verify <file>: read the signature back off the bytes, against the Microsoft root; fail closed
  local f="$1" out
  out="$(osslsigncode verify -CAfile "$ROOTPEM" -TSA-CAfile "$ROOTPEM" "$f" 2>&1)" \
    || { echo "$out" >&2; echo "signature does not verify: $f" >&2; exit 1; }
  grep -qx "Signature verification: ok" <<<"$out" || { echo "$out" >&2; echo "signature does not verify: $f" >&2; exit 1; }
  grep -q "Timestamp Server Signature verification: ok" <<<"$out" \
    || { echo "$out" >&2; echo "no valid timestamp: $f" >&2; exit 1; }
  # The first "Subject:" is the signing certificate's ("Signer's certificate: Signer #0"); its CN must be exactly
  # the publisher (osslsigncode prints "CN=…,O=…" or "/CN=…/O=…" depending on its OpenSSL).
  grep -m1 "Subject:" <<<"$out" | sed 's/^[[:space:]]*Subject:[[:space:]]*//' | tr ',/' '\n\n' \
    | grep -qxF -- "CN=${TOUCHENV_EXPECTED_PUBLISHER}" \
    || { echo "$out" >&2; echo "the signer's CN is not '$TOUCHENV_EXPECTED_PUBLISHER': $f" >&2; exit 1; }
}

