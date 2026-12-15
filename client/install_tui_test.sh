#!/usr/bin/env bash
# Tests for client/install_tui.sh (OS/arch mapping + local fixture SHA256 install + tamper guard).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/client/install_tui.sh"
pass=0
fail=0

ok() {
  local name="$1"
  shift
  if "$@"; then
    echo "PASS  $name"
    pass=$((pass + 1))
  else
    echo "FAIL  $name" >&2
    fail=$((fail + 1))
  fi
}

eq() { test "$1" = "$2"; }

contains() {
  case "$1" in
    *"$2"*) return 0 ;;
    *) return 1 ;;
  esac
}

print_asset() {
  V2_TUI_OS="$1" V2_TUI_ARCH="$2" bash "$SCRIPT" --print-asset
}

echo "== bash -n"
bash -n "$SCRIPT"
ok "bash -n install_tui.sh" true

echo "== OS/arch mapping"
ok "linux x86_64 -> v2-tui-linux-amd64"   eq "$(print_asset Linux x86_64)"  v2-tui-linux-amd64
ok "linux amd64 -> v2-tui-linux-amd64"    eq "$(print_asset linux amd64)"   v2-tui-linux-amd64
ok "darwin arm64 -> v2-tui-darwin-arm64"  eq "$(print_asset Darwin arm64)"  v2-tui-darwin-arm64
ok "darwin aarch64 -> v2-tui-darwin-arm64" eq "$(print_asset darwin aarch64)" v2-tui-darwin-arm64
ok "darwin x86_64 -> v2-tui-darwin-amd64" eq "$(print_asset Darwin x86_64)" v2-tui-darwin-amd64
ok "linux aarch64 -> v2-tui-linux-arm64"  eq "$(print_asset linux aarch64)" v2-tui-linux-arm64

echo "== Darwin mapping never returns a linux asset"
darwin_ok=1
for os in Darwin darwin macOS macos; do
  for arch in arm64 aarch64 x86_64 amd64; do
    name=$(print_asset "$os" "$arch")
    case "$name" in
      v2-tui-darwin-arm64|v2-tui-darwin-amd64) ;;
      *) darwin_ok=0 ;;
    esac
  done
done
ok "Darwin mapping stays on v2-tui-darwin-*" eq "$darwin_ok" 1

echo "== unsupported OS/arch -> non-zero"
for pair in "freebsd:x86_64" "linux:riscv64" "linux:armv7" "Windows:x86_64"; do
  o="${pair%%:*}"; a="${pair##*:}"
  set +e
  err=$(print_asset "$o" "$a" 2>&1)
  rc=$?
  set -e
  ok "$o/$a exits non-zero" test "$rc" -ne 0
  ok "$o/$a prints stderr" test -n "$err"
done

echo "== fixture install + SHA256 verification"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fixture="$tmp/fixture"
dest_dir="$tmp/bin"
mkdir -p "$fixture"
printf '#!/bin/sh\necho v2-tui fixture\n' > "$fixture/v2-tui-linux-amd64"
good_hash=$(sha256sum "$fixture/v2-tui-linux-amd64" | awk '{print $1}')
printf '%s  %s\n' "$good_hash" "v2-tui-linux-amd64" > "$fixture/SHA256SUMS"

out=$(V2_TUI_OS=Linux V2_TUI_ARCH=x86_64 V2_TUI_BASE="file://${fixture}" V2_TUI_DIR="$dest_dir" bash "$SCRIPT" 2>&1)
ok "fixture install wrote dest" test -f "$dest_dir/v2-tui"
ok "dest mode 755" eq "$(stat -c '%a' "$dest_dir/v2-tui")" 755
ok "dest hash matches fixture" eq "$(sha256sum "$dest_dir/v2-tui" | awk '{print $1}')" "$good_hash"
ok "output mentions dest path" contains "$out" "$dest_dir/v2-tui"
ok "output mentions sudo" contains "$out" sudo

echo "== flipped SHA256SUMS does not overwrite"
printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "v2-tui-linux-amd64" > "$fixture/SHA256SUMS"
set +e
out=$(V2_TUI_OS=Linux V2_TUI_ARCH=x86_64 V2_TUI_BASE="file://${fixture}" V2_TUI_DIR="$dest_dir" bash "$SCRIPT" 2>&1)
rc=$?
set -e
ok "flipped SHA exits non-zero" test "$rc" -ne 0
ok "flipped SHA left dest intact" eq "$(sha256sum "$dest_dir/v2-tui" | awk '{print $1}')" "$good_hash"

echo "== missing asset"
set +e
out=$(V2_TUI_OS=Darwin V2_TUI_ARCH=arm64 V2_TUI_BASE="file://${fixture}" V2_TUI_DIR="$tmp/darwin-bin" bash "$SCRIPT" 2>&1)
rc=$?
set -e
ok "missing Darwin asset exits non-zero" test "$rc" -ne 0
ok "missing Darwin prints 没有对应资产" contains "$out" "没有对应资产"
ok "missing Darwin did not write dest" test ! -e "$tmp/darwin-bin/v2-tui"

echo
echo "passed=$pass failed=$fail"
test "$fail" -eq 0
