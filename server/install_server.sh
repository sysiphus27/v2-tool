#!/usr/bin/env bash
#
# install_server.sh - v2-core Linux systemd server install script
# Try `install_server.sh --help` for usage.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 sysiphus27
#

set -e


###
# SCRIPT CONFIGURATION
###

SCRIPT_NAME="$(basename "$0")"
SCRIPT_ARGS=("$@")

# Isolated paths (never touch official /usr/local/bin/v2ray or /usr/local/etc/v2ray)
EXECUTABLE_INSTALL_PATH="${EXECUTABLE_INSTALL_PATH:-/usr/local/bin/v2-core}"
SYSTEMD_SERVICES_DIR="${SYSTEMD_SERVICES_DIR:-/etc/systemd/system}"
CONFIG_DIR="${CONFIG_DIR:-/etc/v2-core}"
DEFAULT_CONFIG_NAME="server"

# GitHub repository publishing v2-core releases
REPO_OWNER="sysiphus27"
REPO_NAME="v2-core"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}"
GITHUB_API_RELEASES="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases"

# Re-fetch URL when running via stdin / process substitution
SCRIPT_SELF_URL="https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh"

CURL_FLAGS=(-q -L -f --retry 5 --retry-delay 10 --retry-max-time 60)


###
# AUTO DETECTED GLOBAL VARIABLES
###

PACKAGE_MANAGEMENT_INSTALL="${PACKAGE_MANAGEMENT_INSTALL:-}"
OPERATING_SYSTEM="${OPERATING_SYSTEM:-}"
ARCHITECTURE="${ARCHITECTURE:-}"
V2_USER="${V2_USER:-}"
V2_HOME_DIR="${V2_HOME_DIR:-}"
V2_LIBC="${V2_LIBC:-}"
SECONTEXT_SYSTEMD_UNIT="${SECONTEXT_SYSTEMD_UNIT:-}"
FORCE_NO_ROOT="${FORCE_NO_ROOT:-}"
FORCE_NO_SYSTEMD="${FORCE_NO_SYSTEMD:-}"
FORCE_NO_SELINUX="${FORCE_NO_SELINUX:-}"


###
# ARGUMENTS
###

OPERATION=
VERSION=
FORCE=
LOCAL_FILE=
SERVER_PORT="${V2_PORT:-443}"
SERVER_PROTOCOL="${V2_PROTOCOL:-vless}"
SERVER_DOMAIN="${V2_DOMAIN:-v2-core.local}"
ENABLE_AUTOSTART="1"
GENERATED_SECRET=""
GENERATED_CERT_HASH=""


###
# COMMAND REPLACEMENT & UTILITIES
###

has_command() {
  type -P "$1" > /dev/null 2>&1
}

curl() {
  command curl "${CURL_FLAGS[@]}" "$@"
}

mktemp() {
  command mktemp "$@" "/tmp/v2inst.XXXXXXXXXX"
}

tput() {
  if has_command tput && [[ -t 2 ]]; then
    command tput "$@" 2>/dev/null || true
  fi
}

tred()    { tput setaf 1; }
tgreen()  { tput setaf 2; }
tyellow() { tput setaf 3; }
tblue()   { tput setaf 4; }
tbold()   { tput bold; }
treset()  { tput sgr0; }

note() {
  echo -e "$SCRIPT_NAME: $(tbold)note: $1$(treset)" >&2
}

warning() {
  echo -e "$SCRIPT_NAME: $(tyellow)warning: $1$(treset)" >&2
}

error() {
  echo -e "$SCRIPT_NAME: $(tred)error: $1$(treset)" >&2
}

has_prefix() {
  local _s="$1"
  local _prefix="$2"
  [[ -z "$_prefix" ]] && return 0
  [[ -z "$_s" ]] && return 1
  [[ "x$_s" != "x${_s#"$_prefix"}" ]]
}

generate_uuid() {
  if [[ -x "$EXECUTABLE_INSTALL_PATH" ]]; then
    local _u
    _u="$("$EXECUTABLE_INSTALL_PATH" uuid 2>/dev/null | head -n 1 || true)"
    if [[ -n "$_u" ]]; then
      echo "$_u"
      return
    fi
  fi
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    cat /proc/sys/kernel/random/uuid
    return
  fi
  dd if=/dev/urandom bs=16 count=1 status=none | od -An -tx1 | tr -d ' \n' | sed 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/'
}

generate_random_password() {
  dd if=/dev/urandom bs=18 count=1 status=none | base64 | tr -d '\n'
}

systemctl() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]] || ! has_command systemctl; then
    warning "Ignored systemd command: systemctl $*"
    return
  fi
  command systemctl "$@"
}

chcon() {
  if ! has_command chcon || [[ "x$FORCE_NO_SELINUX" == "x1" ]]; then
    return
  fi
  command chcon "$@"
}

get_systemd_version() {
  if ! has_command systemctl; then
    return
  fi
  command systemctl --version | head -1 | cut -d ' ' -f 2
}

systemd_unit_working_directory() {
  local _systemd_version
  _systemd_version="$(get_systemd_version || true)"
  if [[ -n "$_systemd_version" && "$_systemd_version" -lt "227" ]]; then
    echo "$V2_HOME_DIR"
    return
  fi
  echo "~"
}

get_selinux_context() {
  local _file="$1"
  local _lsres _sectx=''
  _lsres="$(ls -dZ "$_file" 2>/dev/null | head -1 || true)"
  case "$(echo "$_lsres" | wc -w)" in
    2) _sectx="$(echo "$_lsres" | cut -d ' ' -f 1)" ;;
    5) _sectx="$(echo "$_lsres" | cut -d ' ' -f 4)" ;;
    *) ;;
  esac
  if [[ "x$_sectx" == "x?" ]]; then
    _sectx=""
  fi
  echo "$_sectx"
}

show_argument_error_and_exit() {
  error "$1"
  echo "Try \"$0 --help\" for usage." >&2
  exit 22
}

install_content() {
  local _install_flags="$1"
  local _content="$2"
  local _destination="$3"
  local _overwrite="$4"

  local _tmpfile
  _tmpfile="$(mktemp)"

  echo -ne "Install $_destination ... "
  printf '%s\n' "$_content" > "$_tmpfile"
  if [[ -z "$_overwrite" && -e "$_destination" ]]; then
    echo -e "exists"
  elif install "$_install_flags" "$_tmpfile" "$_destination"; then
    echo -e "ok"
  fi

  rm -f "$_tmpfile"
}

remove_file() {
  local _target="$1"
  if [[ ! -e "$_target" && ! -L "$_target" ]]; then
    return
  fi
  echo -ne "Remove $_target ... "
  if rm -f "$_target"; then
    echo -e "ok"
  fi
}

exec_sudo() {
  local _saved_ifs="$IFS"
  IFS=$'\n'
  local _preserved_env=(
    $(env | grep "^PACKAGE_MANAGEMENT_INSTALL=" || true)
    $(env | grep "^OPERATING_SYSTEM=" || true)
    $(env | grep "^ARCHITECTURE=" || true)
    $(env | grep "^V2_\w*=" || true)
    $(env | grep "^SECONTEXT_SYSTEMD_UNIT=" || true)
    $(env | grep "^FORCE_\w*=" || true)
    $(env | grep "^ALL_PROXY=" || true)
  )
  IFS="$_saved_ifs"

  exec sudo env \
    "${_preserved_env[@]}" \
    "$@"
}

detect_package_manager() {
  if [[ -n "$PACKAGE_MANAGEMENT_INSTALL" ]]; then
    return 0
  fi
  if has_command apt; then
    apt update
    PACKAGE_MANAGEMENT_INSTALL='apt -y --no-install-recommends install'
    return 0
  fi
  if has_command dnf; then
    PACKAGE_MANAGEMENT_INSTALL='dnf -y install'
    return 0
  fi
  if has_command yum; then
    PACKAGE_MANAGEMENT_INSTALL='yum -y install'
    return 0
  fi
  if has_command zypper; then
    PACKAGE_MANAGEMENT_INSTALL='zypper install -y --no-recommends'
    return 0
  fi
  if has_command pacman; then
    PACKAGE_MANAGEMENT_INSTALL='pacman -Syu --noconfirm'
    return 0
  fi
  return 1
}

install_software() {
  local _package_name="$1"
  if ! detect_package_manager; then
    error "Supported package manager is not detected, please install manually: $_package_name"
    exit 65
  fi
  echo "Installing missing dependency '$_package_name' with '$PACKAGE_MANAGEMENT_INSTALL' ... "
  if $PACKAGE_MANAGEMENT_INSTALL "$_package_name"; then
    echo "ok"
  else
    error "Cannot install '$_package_name' with detected package manager."
    exit 65
  fi
}

is_user_exists() {
  id "$1" > /dev/null 2>&1
}

is_elf_executable() {
  local _file="$1"
  local _magic
  _magic="$(od -An -N4 -tx1 "$_file" 2>/dev/null | tr -d '[:space:]' | tr 'A-F' 'a-f')"
  [[ "$_magic" == "7f454c46" ]]
}

rerun_with_sudo() {
  if ! has_command sudo; then
    return 13
  fi

  local _target_script
  if has_prefix "$0" "/dev/" || has_prefix "$0" "/proc/"; then
    local _tmp_script
    _tmp_script="$(mktemp)"
    chmod +x "$_tmp_script"
    if has_command curl; then
      curl -o "$_tmp_script" "$SCRIPT_SELF_URL"
    elif has_command wget; then
      wget -O "$_tmp_script" "$SCRIPT_SELF_URL"
    else
      return 127
    fi
    _target_script="$_tmp_script"
  else
    _target_script="$0"
  fi

  note "Re-running this script with sudo. Specify FORCE_NO_ROOT=1 to force running as current user."
  exec_sudo "$_target_script" "${SCRIPT_ARGS[@]}"
}

check_permission() {
  if [[ "$UID" -eq '0' ]]; then
    return
  fi
  note "The user running this script is not root."
  case "$FORCE_NO_ROOT" in
    '1')
      warning "FORCE_NO_ROOT=1 detected, proceeding without root."
      ;;
    *)
      if ! rerun_with_sudo; then
        error "Please run this script as root or specify FORCE_NO_ROOT=1."
        exit 13
      fi
      ;;
  esac
}

check_environment_operating_system() {
  if [[ -n "$OPERATING_SYSTEM" ]]; then
    warning "OPERATING_SYSTEM=$OPERATING_SYSTEM detected, skipping OS detection."
    if [[ "$OPERATING_SYSTEM" == "linux" ]]; then
      return
    fi
    error "This script only supports Linux (OPERATING_SYSTEM=$OPERATING_SYSTEM is not supported)."
    exit 95
  fi

  if [[ "x$(uname)" == "xLinux" ]]; then
    OPERATING_SYSTEM=linux
    return
  fi

  error "This script only supports Linux."
  exit 95
}

assert_supported_architecture() {
  case "$ARCHITECTURE" in
    'amd64' | 'arm64' | 'armv7' | '386')
      return 0
      ;;
    *)
      error "Architecture '$ARCHITECTURE' is not supported."
      note "Supported Linux assets: v2ray-linux-amd64, v2ray-linux-arm64, v2ray-linux-armv7, v2ray-linux-386."
      exit 8
      ;;
  esac
}

check_environment_architecture() {
  if [[ -n "$ARCHITECTURE" ]]; then
    warning "ARCHITECTURE=$ARCHITECTURE detected, skipping architecture detection."
    assert_supported_architecture
    return
  fi

  case "$(uname -m)" in
    i386 | i686)             ARCHITECTURE='386' ;;
    amd64 | x86_64)          ARCHITECTURE='amd64' ;;
    aarch64 | arm64)         ARCHITECTURE='arm64' ;;
    armv7l | armv7* | armv6*) ARCHITECTURE='armv7' ;;
    *)
      error "The architecture '$(uname -m)' is not supported."
      note "Specify ARCHITECTURE=<amd64|arm64|armv7|386> to override detection."
      exit 8
      ;;
  esac
}

check_environment_libc() {
  case "${V2_LIBC:-gnu}" in
    gnu | musl) ;;
    *)
      error "V2_LIBC must be 'gnu' or 'musl' (got '$V2_LIBC')."
      exit 8
      ;;
  esac
}

check_environment_systemd() {
  if [[ -d "/run/systemd/system" ]] || grep -q systemd <(ls -l /sbin/init 2>/dev/null || true); then
    return
  fi

  case "$FORCE_NO_SYSTEMD" in
    '1')
      warning "FORCE_NO_SYSTEMD=1, proceeding even though systemd was not detected."
      ;;
    '2')
      warning "FORCE_NO_SYSTEMD=2, proceeding and skipping all systemd commands."
      ;;
    *)
      error "This script only supports Linux distributions with systemd."
      note "Specify FORCE_NO_SYSTEMD=1 or FORCE_NO_SYSTEMD=2 to override."
      exit 95
      ;;
  esac
}

check_environment_selinux() {
  if ! has_command getenforce; then
    return
  fi
  note "SELinux is detected"
  if [[ "x$FORCE_NO_SELINUX" == "x1" ]]; then
    warning "FORCE_NO_SELINUX=1, skipping SELinux commands."
    return
  fi
  if [[ -z "$SECONTEXT_SYSTEMD_UNIT" && -z "$FORCE_NO_SYSTEMD" && -e "$SYSTEMD_SERVICES_DIR" ]]; then
    local _sectx
    _sectx="$(get_selinux_context "$SYSTEMD_SERVICES_DIR")"
    if [[ -n "$_sectx" ]]; then
      SECONTEXT_SYSTEMD_UNIT="$_sectx"
    fi
  fi
}

check_environment_curl() {
  has_command curl || install_software curl
}

check_environment_grep() {
  has_command grep || install_software grep
}

check_environment() {
  check_environment_operating_system
  check_environment_architecture
  check_environment_libc
  check_environment_systemd
  check_environment_selinux
  check_environment_curl
  check_environment_grep
}

vercmp_segment() {
  local _lhs="$1" _rhs="$2"
  [[ "x$_lhs" == "x$_rhs" ]] && { echo 0; return; }
  [[ -z "$_lhs" ]] && { echo -1; return; }
  [[ -z "$_rhs" ]] && { echo 1; return; }
  local _lhs_num="${_lhs//[A-Za-z]*/}"
  local _rhs_num="${_rhs//[A-Za-z]*/}"
  [[ "x$_lhs_num" == "x$_rhs_num" ]] && { echo 0; return; }
  [[ -z "$_lhs_num" ]] && { echo -1; return; }
  [[ -z "$_rhs_num" ]] && { echo 1; return; }
  local _numcmp=$((10#$_lhs_num - 10#$_rhs_num))
  [[ "$_numcmp" -ne 0 ]] && { echo "$_numcmp"; return; }
  local _lhs_suffix="${_lhs#"$_lhs_num"}"
  local _rhs_suffix="${_rhs#"$_rhs_num"}"
  [[ "x$_lhs_suffix" == "x$_rhs_suffix" ]] && { echo 0; return; }
  [[ -z "$_lhs_suffix" ]] && { echo 1; return; }
  [[ -z "$_rhs_suffix" ]] && { echo -1; return; }
  [[ "$_lhs_suffix" < "$_rhs_suffix" ]] && { echo -1; return; }
  echo 1
}

vercmp() {
  local _lhs="${1#v}" _rhs="${2#v}"
  while [[ -n "$_lhs" && -n "$_rhs" ]]; do
    local _clhs="${_lhs/.*/}"
    local _crhs="${_rhs/.*/}"
    local _segcmp
    _segcmp="$(vercmp_segment "$_clhs" "$_crhs")"
    if [[ "$_segcmp" -ne 0 ]]; then
      echo "$_segcmp"
      return
    fi
    _lhs="${_lhs#"$_clhs"}"
    _lhs="${_lhs#.}"
    _rhs="${_rhs#"$_crhs"}"
    _rhs="${_rhs#.}"
  done
  [[ "x$_lhs" == "x$_rhs" ]] && { echo 0; return; }
  [[ -z "$_lhs" ]] && { echo -1; return; }
  echo 1
}

check_v2_user() {
  local _default_user="$1"
  if [[ -n "$V2_USER" ]]; then
    return
  fi
  if [[ ! -e "$SYSTEMD_SERVICES_DIR/v2-core.service" ]]; then
    V2_USER="$_default_user"
    return
  fi
  V2_USER="$(grep -o '^User=\w*' "$SYSTEMD_SERVICES_DIR/v2-core.service" | tail -1 | cut -d '=' -f 2 || true)"
  if [[ -z "$V2_USER" ]]; then
    V2_USER="$_default_user"
  fi
}

check_v2_homedir() {
  local _default_home="$1"
  if [[ -n "$V2_HOME_DIR" ]]; then
    return
  fi
  if ! is_user_exists "$V2_USER"; then
    V2_HOME_DIR="$_default_home"
    return
  fi
  V2_HOME_DIR="$(eval echo ~"$V2_USER")"
}

note_official_v2ray_if_present() {
  if [[ -f "/usr/local/bin/v2ray" || -h "/usr/local/bin/v2ray" ]]; then
    note "Official v2ray is present at /usr/local/bin/v2ray and was not modified."
    note "Official config stays at /usr/local/etc/v2ray; this script only manages $CONFIG_DIR."
  fi
}


###
# ARGUMENTS PARSER
###

show_usage_and_exit() {
  echo
  echo -e "\t$(tbold)$SCRIPT_NAME$(treset) - v2-core Linux systemd server install script"
  echo
  echo -e "Usage:"
  echo
  echo -e "$(tbold)Install or upgrade v2-core (auto-enables systemd service on boot)$(treset)"
  echo -e "\t$0 [ -f | -l <file> | --version <ver> | --port <port> | --protocol <vless|vmess|trojan> | --domain <sni> | --no-enable ]"
  echo -e "Flags:"
  echo -e "\t-f, --force\t\tForce reinstall even if already latest."
  echo -e "\t-l, --local <file>\tInstall local v2ray ELF binary instead of downloading."
  echo -e "\t--version <version>\tInstall specified release tag (e.g. v0.0.1)."
  echo -e "\t--port <port>\t\tListening port for generated config (default: 443)."
  echo -e "\t--protocol <proto>\tProtocol for generated config: vless (default), vmess, trojan."
  echo -e "\t--domain <domain>\tSNI / CN for generated self-signed cert (default: v2-core.local)."
  echo -e "\t--no-enable\t\tDo not run 'systemctl enable --now v2-core.service' after install."
  echo
  echo -e "$(tbold)Remove v2-core$(treset)"
  echo -e "\t$0 --remove"
  echo
  echo -e "$(tbold)Check for update$(treset)"
  echo -e "\t$0 -c | --check"
  echo
  echo -e "Environment:"
  echo -e "\tV2_USER, V2_HOME_DIR, V2_PORT, V2_PROTOCOL, V2_DOMAIN, ARCHITECTURE, V2_LIBC=gnu|musl"
  echo -e "\tFORCE_NO_ROOT, FORCE_NO_SYSTEMD, FORCE_NO_SELINUX, ALL_PROXY"
  exit 0
}

parse_arguments() {
  while [[ "$#" -gt '0' ]]; do
    case "$1" in
      '--remove')
        [[ -n "$OPERATION" && "$OPERATION" != 'remove' ]] && show_argument_error_and_exit "Option '--remove' conflicts with other options."
        OPERATION='remove'
        ;;
      '--version')
        VERSION="$2"
        [[ -z "$VERSION" ]] && show_argument_error_and_exit "Missing value for '--version'."
        shift
        ;;
      '-c' | '--check')
        [[ -n "$OPERATION" && "$OPERATION" != 'check_update' ]] && show_argument_error_and_exit "Option '--check' conflicts with other options."
        OPERATION='check_update'
        ;;
      '-f' | '--force')
        FORCE='1'
        ;;
      '-l' | '--local')
        LOCAL_FILE="$2"
        [[ -z "$LOCAL_FILE" ]] && show_argument_error_and_exit "Missing value for '--local'."
        shift
        ;;
      '--port')
        SERVER_PORT="$2"
        [[ ! "$SERVER_PORT" =~ ^[0-9]+$ ]] && show_argument_error_and_exit "Invalid port '$SERVER_PORT'."
        shift
        ;;
      '--protocol')
        SERVER_PROTOCOL="$2"
        case "$SERVER_PROTOCOL" in
          vless|vmess|trojan) ;;
          *) show_argument_error_and_exit "Unsupported protocol '$SERVER_PROTOCOL' (expected vless, vmess, or trojan)." ;;
        esac
        shift
        ;;
      '--domain')
        SERVER_DOMAIN="$2"
        [[ -z "$SERVER_DOMAIN" ]] && show_argument_error_and_exit "Missing value for '--domain'."
        shift
        ;;
      '--no-enable')
        ENABLE_AUTOSTART="0"
        ;;
      '-h' | '--help')
        show_usage_and_exit
        ;;
      *)
        show_argument_error_and_exit "Unknown option '$1'"
        ;;
    esac
    shift
  done

  if [[ -z "$OPERATION" ]]; then
    OPERATION='install'
  fi

  case "$OPERATION" in
    'install')
      if [[ -n "$VERSION" && -n "$LOCAL_FILE" ]]; then
        show_argument_error_and_exit '--version and --local cannot be used together.'
      fi
      ;;
    *)
      [[ -n "$VERSION" ]] && show_argument_error_and_exit "--version is only valid for install."
      [[ -n "$LOCAL_FILE" ]] && show_argument_error_and_exit "--local is only valid for install."
      ;;
  esac
}


###
# FILE TEMPLATES
###

tpl_v2_server_service_base() {
  local _config_name="$1"
  cat << EOF
[Unit]
Description=v2-core Service (${_config_name}.json)
Documentation=https://github.com/sysiphus27/v2-core
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=$V2_USER
Group=$V2_USER
WorkingDirectory=$(systemd_unit_working_directory)
Environment=V2RAY_LOG_LEVEL=info
ExecStartPre=$EXECUTABLE_INSTALL_PATH test -c ${CONFIG_DIR}/${_config_name}.json
ExecStart=$EXECUTABLE_INSTALL_PATH run -c ${CONFIG_DIR}/${_config_name}.json
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
}

tpl_v2_server_service() {
  tpl_v2_server_service_base "$DEFAULT_CONFIG_NAME"
}

tpl_v2_server_x_service() {
  tpl_v2_server_service_base '%i'
}

tpl_server_json() {
  local _proto="$1"
  local _port="$2"
  local _secret="$3"

  case "$_proto" in
    vmess)
      cat << EOF
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [
    {
      "tag": "vmess-in",
      "listen": "0.0.0.0",
      "port": ${_port},
      "protocol": "vmess",
      "settings": {
        "clients": [
          {
            "id": "${_secret}"
          }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": {
          "path": "/ws"
        },
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {
              "certificateFile": "${CONFIG_DIR}/server.crt",
              "keyFile": "${CONFIG_DIR}/server.key"
            }
          ]
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {}
    },
    {
      "tag": "blocked",
      "protocol": "blackhole",
      "settings": {}
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"],
        "outboundTag": "blocked"
      }
    ]
  }
}
EOF
      ;;
    trojan)
      cat << EOF
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [
    {
      "tag": "trojan-in",
      "listen": "0.0.0.0",
      "port": ${_port},
      "protocol": "trojan",
      "settings": {
        "clients": [
          {
            "password": "${_secret}"
          }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {
              "certificateFile": "${CONFIG_DIR}/server.crt",
              "keyFile": "${CONFIG_DIR}/server.key"
            }
          ]
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {}
    },
    {
      "tag": "blocked",
      "protocol": "blackhole",
      "settings": {}
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"],
        "outboundTag": "blocked"
      }
    ]
  }
}
EOF
      ;;
    *)
      cat << EOF
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [
    {
      "tag": "vless-in",
      "listen": "0.0.0.0",
      "port": ${_port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${_secret}"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {
              "certificateFile": "${CONFIG_DIR}/server.crt",
              "keyFile": "${CONFIG_DIR}/server.key"
            }
          ]
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {}
    },
    {
      "tag": "blocked",
      "protocol": "blackhole",
      "settings": {}
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"],
        "outboundTag": "blocked"
      }
    ]
  }
}
EOF
      ;;
  esac
}


###
# SYSTEMD HELPERS
###

get_running_services() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]]; then
    return
  fi
  systemctl list-units --type=service --state=active --plain --no-legend \
    | awk '{print $1}' \
    | grep -E '^v2-core(@.+)?\.service$' || true
}

restart_running_services() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]]; then
    return
  fi
  local _svcs
  _svcs="$(get_running_services)"
  if [[ -z "$_svcs" ]]; then
    return
  fi
  echo "Restarting running services ... "
  for service in $_svcs; do
    echo -ne "Restarting $service ... "
    systemctl restart "$service"
    echo "done"
  done
}

stop_and_disable_services() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]]; then
    return
  fi
  echo "Stopping and disabling v2-core services ... "
  for service in $(get_running_services); do
    echo -ne "Stopping $service ... "
    systemctl stop "$service" || true
    echo "done"
  done
  systemctl disable v2-core.service 2>/dev/null || true
}


###
# GITHUB RELEASE DOWNLOAD & SHA256 VERIFICATION
###

github_api_get() {
  local _url="$1" _out="$2"
  command curl -q -sS -L --retry 5 --retry-delay 10 --retry-max-time 60 \
    -w '%{http_code}' -o "$_out" "$_url" || true
}

parse_json_string_field() {
  sed -n "s/.*\"${2}\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -1
}

release_has_asset() {
  grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${2}\"" "$1"
}

fetch_release_json() {
  local _url="$1" _out="$2" _code
  _code="$(github_api_get "$_url" "$_out")"
  if [[ "$_code" == "404" ]]; then
    error "GitHub Release not found for ${REPO_OWNER}/${REPO_NAME} (HTTP 404)."
    note "Publish a release or install with --local FILE."
    rm -f "$_out"
    exit 11
  fi
  if [[ "$_code" != "200" ]]; then
    error "Failed to query GitHub Releases (HTTP ${_code:-000})."
    note "Check your network or install with --local FILE."
    rm -f "$_out"
    exit 11
  fi
}

v2_asset_name() {
  local _libc="${V2_LIBC:-gnu}"
  local _name="v2ray-linux-${ARCHITECTURE}"
  case "$_libc" in
    musl) echo "${_name}-musl" ;;
    *)    echo "$_name" ;;
  esac
}

is_v2_installed() {
  [[ -f "$EXECUTABLE_INSTALL_PATH" || -h "$EXECUTABLE_INSTALL_PATH" ]]
}

get_installed_version() {
  if ! is_v2_installed; then
    return
  fi
  # Parse `V2Ray 0.0.1 (v2-core Pure Rust, linux/x86_64)` -> `0.0.1`
  local _line _ver
  _line="$("$EXECUTABLE_INSTALL_PATH" version 2>/dev/null | head -n 1 || true)"
  _ver="$(echo "$_line" | awk '{for (i=1;i<=NF;i++) if ($i ~ /^v?[0-9]+\.[0-9]+/) {print $i; exit}}')"
  echo "${_ver#v}"
}

get_latest_version() {
  if [[ -n "$VERSION" ]]; then
    if [[ "$VERSION" != v* ]]; then
      echo "v${VERSION}"
    else
      echo "$VERSION"
    fi
    return
  fi

  local _tmpfile _latest
  _tmpfile="$(mktemp)"
  fetch_release_json "${GITHUB_API_RELEASES}/latest" "$_tmpfile"
  _latest="$(parse_json_string_field "$_tmpfile" "tag_name")"
  rm -f "$_tmpfile"

  if [[ -z "$_latest" ]]; then
    error "GitHub latest release has no tag_name."
    exit 11
  fi
  echo "$_latest"
}

verify_sha256_if_available() {
  local _tag="$1" _asset="$2" _file="$3"
  local _sums_tmp _sums_url _expected _got
  _sums_tmp="$(mktemp)"
  _sums_url="$REPO_URL/releases/download/${_tag}/SHA256SUMS"

  if ! curl -R -H 'Cache-Control: no-cache' "$_sums_url" -o "$_sums_tmp" 2>/dev/null; then
    warning "SHA256SUMS not available for ${_tag}; skipping checksum verification."
    rm -f "$_sums_tmp"
    return 0
  fi

  _expected="$(awk -v n="$_asset" '$2 == n || $2 == ("*" n) { print $1; exit }' "$_sums_tmp")"
  rm -f "$_sums_tmp"

  if [[ -z "$_expected" ]]; then
    error "SHA256SUMS for ${_tag} has no entry for ${_asset}."
    return 11
  fi

  if has_command sha256sum; then
    _got="$(sha256sum "$_file" | awk '{print $1}')"
  elif has_command shasum; then
    _got="$(shasum -a 256 "$_file" | awk '{print $1}')"
  else
    warning "No sha256sum/shasum found; skipping checksum verification."
    return 0
  fi

  if [[ "$_got" != "$_expected" ]]; then
    error "SHA256 mismatch for ${_asset}: expected ${_expected}, got ${_got}."
    return 11
  fi
  note "SHA256 verified ($_asset)"
  return 0
}

download_v2() {
  local _tag="$1" _destination="$2" _asset _url
  _asset="$(v2_asset_name)"

  if [[ "${V2_LIBC:-gnu}" == "musl" ]]; then
    local _meta
    _meta="$(mktemp)"
    fetch_release_json "${GITHUB_API_RELEASES}/tags/${_tag}" "$_meta"
    if ! release_has_asset "$_meta" "$_asset"; then
      error "V2_LIBC=musl requested, but release '${_tag}' has no asset '${_asset}'."
      rm -f "$_meta"
      return 11
    fi
    rm -f "$_meta"
  fi

  _url="$REPO_URL/releases/download/${_tag}/${_asset}"
  echo "Downloading v2-core binary: $_url ..."
  if ! curl -R -H 'Cache-Control: no-cache' "$_url" -o "$_destination"; then
    error "Download failed. Check your network or install with --local FILE."
    return 11
  fi

  if ! is_elf_executable "$_destination"; then
    error "Downloaded file is not a valid Linux ELF executable."
    return 11
  fi

  verify_sha256_if_available "$_tag" "$_asset" "$_destination"
}

check_update() {
  local _installed _latest _cmp
  echo -ne "Checking installed version ... "
  _installed="$(get_installed_version || true)"
  if [[ -n "$_installed" ]]; then
    echo "$_installed"
  else
    echo "not installed"
  fi

  echo -ne "Checking latest version ... "
  _latest="$(get_latest_version)" || exit $?
  echo "$_latest"
  VERSION="$_latest"

  if [[ -z "$_installed" ]]; then
    return 0
  fi
  _cmp="$(vercmp "$_installed" "$_latest")"
  [[ "$_cmp" -lt 0 ]]
}


###
# INSTALL / REMOVE ENTRYPOINTS
###

perform_install_binary() {
  if [[ -n "$LOCAL_FILE" ]]; then
    note "Performing local install: $LOCAL_FILE"
    [[ -f "$LOCAL_FILE" ]] || { error "Local file '$LOCAL_FILE' does not exist."; exit 2; }
    is_elf_executable "$LOCAL_FILE" || { error "Local file '$LOCAL_FILE' is not an ELF executable."; exit 2; }
    echo -ne "Installing $EXECUTABLE_INSTALL_PATH ... "
    install -Dm755 "$LOCAL_FILE" "$EXECUTABLE_INSTALL_PATH"
    echo "ok"
    return
  fi

  local _tmpfile
  _tmpfile="$(mktemp)"
  if ! download_v2 "$VERSION" "$_tmpfile"; then
    rm -f "$_tmpfile"
    exit 11
  fi

  echo -ne "Installing $EXECUTABLE_INSTALL_PATH ... "
  install -Dm755 "$_tmpfile" "$EXECUTABLE_INSTALL_PATH"
  echo "ok"
  rm -f "$_tmpfile"
}

perform_install_user() {
  if ! is_user_exists "$V2_USER"; then
    echo -ne "Creating system user $V2_USER ... "
    useradd -r -s /usr/sbin/nologin -d "$V2_HOME_DIR" -m "$V2_USER" 2>/dev/null \
      || useradd -r -d "$V2_HOME_DIR" -m "$V2_USER"
    echo "ok"
  fi
}

perform_install_certs_and_config() {
  mkdir -p "$CONFIG_DIR"

  local _crt="${CONFIG_DIR}/server.crt"
  local _key="${CONFIG_DIR}/server.key"
  local _cfg="${CONFIG_DIR}/${DEFAULT_CONFIG_NAME}.json"

  if [[ ! -f "$_crt" || ! -f "$_key" ]]; then
    echo -ne "Generating self-signed P-256 TLS certificate (${SERVER_DOMAIN}) ... "
    local _pem_tmp
    _pem_tmp="$(mktemp)"
    "$EXECUTABLE_INSTALL_PATH" tls cert --domain "$SERVER_DOMAIN" > "$_pem_tmp"
    awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' "$_pem_tmp" > "$_crt"
    awk '/BEGIN .*PRIVATE KEY/,/END .*PRIVATE KEY/' "$_pem_tmp" > "$_key"
    rm -f "$_pem_tmp"
    chmod 644 "$_crt"
    chmod 640 "$_key"
    echo "ok"
  fi

  if [[ -f "$_crt" ]]; then
    GENERATED_CERT_HASH="$("$EXECUTABLE_INSTALL_PATH" tls hash --cert "$_crt" 2>/dev/null | sed -n 's/^CERT CHAIN SHA256 HASH:[[:space:]]*//p' | head -n 1 || true)"
  fi

  if [[ ! -e "$_cfg" ]]; then
    if [[ "$SERVER_PROTOCOL" == "trojan" ]]; then
      GENERATED_SECRET="$(generate_random_password)"
    else
      GENERATED_SECRET="$(generate_uuid)"
    fi
    install_content -Dm640 "$(tpl_server_json "$SERVER_PROTOCOL" "$SERVER_PORT" "$GENERATED_SECRET")" "$_cfg" ""
  else
    echo "Install $_cfg ... exists"
  fi

  if is_user_exists "$V2_USER"; then
    chown -R "${V2_USER}:${V2_USER}" "$CONFIG_DIR" 2>/dev/null || true
    chmod 640 "$_key" "$_cfg" 2>/dev/null || true
  fi

  echo -ne "Validating $_cfg ... "
  if "$EXECUTABLE_INSTALL_PATH" test -c "$_cfg" >/dev/null 2>&1; then
    echo "ok"
  else
    echo "failed"
    "$EXECUTABLE_INSTALL_PATH" test -c "$_cfg" || true
    exit 23
  fi
}

perform_install_systemd() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]]; then
    return
  fi

  install_content -Dm644 "$(tpl_v2_server_service)" "$SYSTEMD_SERVICES_DIR/v2-core.service" "1"
  install_content -Dm644 "$(tpl_v2_server_x_service)" "$SYSTEMD_SERVICES_DIR/v2-core@.service" "1"

  if [[ -n "$SECONTEXT_SYSTEMD_UNIT" ]]; then
    chcon "$SECONTEXT_SYSTEMD_UNIT" "$SYSTEMD_SERVICES_DIR/v2-core.service"
    chcon "$SECONTEXT_SYSTEMD_UNIT" "$SYSTEMD_SERVICES_DIR/v2-core@.service"
  fi

  systemctl daemon-reload
}

perform_enable_and_start() {
  if [[ "x$FORCE_NO_SYSTEMD" == "x2" ]]; then
    return
  fi
  if [[ "$ENABLE_AUTOSTART" != "1" ]]; then
    note "--no-enable set; skipping 'systemctl enable --now v2-core.service'."
    return
  fi

  echo -ne "Enabling and starting v2-core.service (systemd autostart) ... "
  systemctl enable --now v2-core.service
  echo "ok"
}

perform_install() {
  local _is_fresh_install=""
  if ! is_v2_installed; then
    _is_fresh_install=1
  fi

  local _is_update_required=""
  if [[ -n "$LOCAL_FILE" ]]; then
    _is_update_required=1
  elif [[ -n "$VERSION" ]]; then
    VERSION="$(get_latest_version)"
    _is_update_required=1
  elif check_update; then
    _is_update_required=1
  fi

  if [[ "x$FORCE" == "x1" ]]; then
    if [[ -z "$_is_update_required" ]]; then
      note "Option '--force' detected; reinstalling latest version."
    fi
    _is_update_required=1
  fi

  if [[ -n "$_is_update_required" ]]; then
    perform_install_binary
  fi

  perform_install_user
  perform_install_certs_and_config
  perform_install_systemd
  note_official_v2ray_if_present

  if [[ -z "$_is_update_required" ]]; then
    echo
    echo "$(tgreen)Installed v2-core version is already up-to-date.$(treset)"
    echo
  elif [[ -n "$_is_fresh_install" ]]; then
    perform_enable_and_start

    echo
    echo -e "$(tbold)v2-core has been successfully installed!$(treset)"
    echo
    echo -e "  Binary:     $(tgreen)$EXECUTABLE_INSTALL_PATH$(treset)"
    echo -e "  Config:     $(tgreen)${CONFIG_DIR}/${DEFAULT_CONFIG_NAME}.json$(treset)"
    echo -e "  Service:    $(tgreen)v2-core.service$(treset) (autostart enabled=$([[ "$ENABLE_AUTOSTART" == "1" ]] && echo yes || echo no))"
    if [[ -n "$GENERATED_SECRET" ]]; then
      echo
      echo -e "$(tbold)Client connection details (paste into v2-tui):$(treset)"
      echo -e "  Protocol:   ${SERVER_PROTOCOL}"
      echo -e "  Port:       ${SERVER_PORT} (TCP)"
      echo -e "  Auth/UUID:  $(tgreen)${GENERATED_SECRET}$(treset)"
      echo -e "  TLS SNI:    ${SERVER_DOMAIN}"
      if [[ -n "$GENERATED_CERT_HASH" ]]; then
        echo -e "  Cert Pin:   $(tblue)${GENERATED_CERT_HASH}$(treset)"
      fi
    fi
    echo
    echo -e "Useful commands:"
    echo -e "  systemctl status v2-core.service"
    echo -e "  journalctl -u v2-core.service -f"
    echo -e "  ufw allow ${SERVER_PORT}/tcp   # or firewall-cmd --permanent --add-port=${SERVER_PORT}/tcp && firewall-cmd --reload"
    echo
  else
    restart_running_services
    echo
    echo -e "$(tbold)v2-core has been successfully updated${VERSION:+ to $VERSION}.$(treset)"
    echo -e "Changelog: $(tblue)$REPO_URL/releases$(treset)"
    echo
  fi
}

perform_remove() {
  stop_and_disable_services
  remove_file "$EXECUTABLE_INSTALL_PATH"
  remove_file "$SYSTEMD_SERVICES_DIR/v2-core.service"
  remove_file "$SYSTEMD_SERVICES_DIR/v2-core@.service"
  if [[ "x$FORCE_NO_SYSTEMD" != "x2" ]]; then
    systemctl daemon-reload
  fi

  note_official_v2ray_if_present

  echo
  echo -e "$(tbold)v2-core has been removed from your server.$(treset)"
  echo -e "Configuration and user were preserved. Remove manually if desired:"
  echo -e "\t$(tred)rm -rf $CONFIG_DIR$(treset)"
  if [[ "x$V2_USER" != "xroot" ]]; then
    echo -e "\t$(tred)userdel -r $V2_USER$(treset)"
  fi
  echo
}

perform_check_update() {
  if check_update; then
    echo
    echo -e "$(tbold)Update available: $VERSION$(treset)"
    echo -e "$(tgreen)Run this script without arguments to upgrade.$(treset)"
    echo
  else
    echo
    echo "$(tgreen)Installed version is up-to-date.$(treset)"
    echo
  fi
}

main() {
  parse_arguments "$@"

  check_permission
  check_environment
  check_v2_user "v2core"
  check_v2_homedir "/var/lib/$V2_USER"

  case "$OPERATION" in
    "install")      perform_install ;;
    "remove")       perform_remove ;;
    "check_update") perform_check_update ;;
    *)
      error "Unknown operation '$OPERATION'."
      exit 64
      ;;
  esac
}

main "$@"

# vim:set ft=bash ts=2 sw=2 sts=2 et:
