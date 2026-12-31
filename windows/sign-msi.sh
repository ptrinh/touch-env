#!/usr/bin/env bash
# Sign the MSIs built by the windows-msi workflow, on a Mac (maintainer only), for the Microsoft Store.
#
#   windows/sign-msi.sh v1.9.1 [RUN_ID]
#
#  1. Downloads the two unsigned MSIs (x64, arm64) from that windows-msi run (default: its newest successful run),
#     and checks they are named for that version.
#  2. Signs each with Azure Trusted Signing and verifies the signature, as windows/release.sh does the exes
#     (windows/signing.sh: same target, token and checks).
#  3. Puts them in dist/ with a .sha256 each, and prints the `gh release upload` command. Uploads nothing.
#
# Run the workflow first: gh workflow run windows-msi -f tag=v1.9.1
set -euo pipefail

WIN="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$WIN/.." && pwd)"
DIST="$ROOT/dist"

TAG="${1:-}"
[[ "$TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "usage: $0 vX.Y.Z [RUN_ID]" >&2; exit 2; }
VERSION="${BASH_REMATCH[1]}"
RUN="${2:-}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1" >&2; exit 1; }; }
for t in gh shasum; do need "$t"; done
# shellcheck source=signing.sh
. "$WIN/signing.sh"
signing_setup

if [ -z "$RUN" ]; then
  RUN="$(gh run list -R ptrinh/touch-env -w windows-msi -s success -L 1 --json databaseId -q '.[0].databaseId')"
  [ -n "$RUN" ] || { echo "no successful windows-msi run: gh workflow run windows-msi -f tag=$TAG" >&2; exit 1; }
fi
echo "== touchenv $VERSION MSIs from windows-msi run $RUN"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$DIST"
OUT=()
for arch in x64 arm64; do
  msi="touchenv-$VERSION-windows-$arch.msi"
  gh run download "$RUN" -R ptrinh/touch-env -n "touchenv-msi-$arch" -D "$WORK/$arch"
  [ -f "$WORK/$arch/$msi" ] || { echo "run $RUN has no $msi (built for another tag?): $(ls "$WORK/$arch")" >&2; exit 1; }
  sign "$WORK/$arch/$msi"
  verify "$WORK/$arch/$msi"
  echo "-- $arch: signed, timestamped and verified ($TOUCHENV_EXPECTED_PUBLISHER)"
  rm -f "$DIST/$msi" "$DIST/$msi.sha256"
  cp "$WORK/$arch/$msi" "$DIST/$msi"
  (cd "$DIST" && shasum -a 256 "$msi" > "$msi.sha256" && cat "$msi.sha256")
  OUT+=("dist/$msi" "dist/$msi.sha256")
done
cat <<EOF
== done. Nothing was uploaded.

To attach them to the release (from $ROOT):

  gh release upload $TAG ${OUT[*]} --clobber
EOF
