#!/usr/bin/env bash
# install_tui.sh — download v2-tui for this OS/arch from sysiphus27/v2-tool Releases.
# bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
#
# V2_TUI_TAG  Release tag (default: latest)
# V2_TUI_DIR  Install directory (default: $HOME/.v2/bin)
# Never sudo, never start the TUI, never download v2ray, never write client config.

set -euo pipefail

v2_tui_asset_name() {
  local os arch
  os=$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')
  arch=$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]')

  case "$os" in
    windows|windows_nt|mingw*|msys*|cygwin*)
      echo "v2-tui 不支持 Windows（没有 Windows TUN）。" >&2
      return 1
      ;;
    darwin|macos)
      os=darwin
      ;;
    linux)
      os=linux
      ;;
    *)
      echo "无法识别的系统/架构：${1:-} ${2:-}" >&2
      return 1
      ;;
  esac

  case "$arch" in
    aarch64|arm64)
      arch=arm64
      ;;
    x86_64|amd64)
      arch=amd64
      ;;
    *)
      echo "无法识别的系统/架构：${1:-} ${2:-}" >&2
      return 1
      ;;
  esac

  printf 'v2-tui-%s-%s\n' "$os" "$arch"
}

v2_tui_sha256() {
  local f="$1"
  if [[ "$(uname -s)" == Darwin ]]; then
    shasum -a 256 "$f" | awk '{print $1}'
  else
    sha256sum "$f" | awk '{print $1}'
  fi
}

v2_tui_sums_hash() {
  local sums="$1" name="$2"
  awk -v n="$name" '
    $2 == n || $2 == ("*" n) { print $1; found=1; exit }
    END { if (!found) exit 1 }
  ' "$sums"
}

# Returns 0 on HTTP 200, 2 on 404 / missing file, 1 otherwise.
v2_tui_curl() {
  local url="$1" out="$2" code rc
  set +e
  code=$(curl -fL -A "v2-tui-install" -o "$out" -w '%{http_code}' "$url")
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    return 0
  fi
  if [[ "$code" == 404 ]]; then
    return 2
  fi
  return 1
}

v2_tui_download_base() {
  if [[ -n "${V2_TUI_BASE:-}" ]]; then
    printf '%s\n' "${V2_TUI_BASE%/}"
  elif [[ -n "${V2_TUI_TAG:-}" ]]; then
    printf 'https://github.com/sysiphus27/v2-tool/releases/download/%s\n' "$V2_TUI_TAG"
  else
    printf 'https://github.com/sysiphus27/v2-tool/releases/latest/download\n'
  fi
}

_V2_TUI_TMP=

v2_tui_cleanup() {
  if [[ -n "${_V2_TUI_TMP:-}" ]]; then
    rm -rf "$_V2_TUI_TMP"
    _V2_TUI_TMP=
  fi
}

v2_tui_install() {
  local os arch asset dest dest_dir base expected got staged
  os="${V2_TUI_OS:-$(uname -s)}"
  arch="${V2_TUI_ARCH:-$(uname -m)}"
  asset=$(v2_tui_asset_name "$os" "$arch") || return $?

  dest_dir="${V2_TUI_DIR:-$HOME/.v2/bin}"
  dest="${dest_dir}/v2-tui"
  base=$(v2_tui_download_base)

  command -v curl >/dev/null || {
    echo "需要 curl。" >&2
    return 1
  }

  _V2_TUI_TMP=$(mktemp -d)
  trap v2_tui_cleanup EXIT

  if ! v2_tui_curl "${base}/${asset}" "${_V2_TUI_TMP}/${asset}"; then
    echo "没有对应资产：${asset}" >&2
    return 1
  fi
  if ! v2_tui_curl "${base}/SHA256SUMS" "${_V2_TUI_TMP}/SHA256SUMS"; then
    echo "没有对应资产：SHA256SUMS" >&2
    return 1
  fi

  expected=$(v2_tui_sums_hash "${_V2_TUI_TMP}/SHA256SUMS" "$asset") || {
    echo "没有对应资产：${asset}" >&2
    return 1
  }
  got=$(v2_tui_sha256 "${_V2_TUI_TMP}/${asset}")
  if [[ "$got" != "$expected" ]]; then
    echo "SHA256 校验失败，未覆盖 ${dest}" >&2
    return 1
  fi

  mkdir -p "$dest_dir"
  staged="${dest_dir}/.v2-tui.$$.tmp"
  cp "${_V2_TUI_TMP}/${asset}" "$staged"
  chmod 755 "$staged"
  mv "$staged" "$dest"
  chmod 755 "$dest"

  echo "已安装：${dest}"
  echo "运行：${dest}"
  echo "TUN/utun 仍需要 sudo。"
  echo "说明：https://github.com/sysiphus27/v2-tool/blob/main/client/tui.md"
}

if [[ "${BASH_SOURCE[0]:-}" == "$0" ]]; then
  if [[ "${1:-}" == --print-asset ]]; then
    v2_tui_asset_name "${V2_TUI_OS:-$(uname -s)}" "${V2_TUI_ARCH:-$(uname -m)}"
    exit $?
  fi
  v2_tui_install
fi
