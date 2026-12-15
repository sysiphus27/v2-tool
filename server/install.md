# v2-core Linux 服务端一键安装说明

在 Linux + systemd 上一键安装、升级、检查更新或卸载 [`v2-core`](https://github.com/sysiphus27/v2-core) 服务端，并默认将其注册启用为 systemd 开机自启动服务。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
```

使用本地编译好的二进制离线安装：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh) --local /path/to/v2ray-linux-amd64
```

## 常用参数

| 参数 | 说明 |
|---|---|
| *（无参数）* | 安装或升级到最新 GitHub Release，生成默认配置与自签证书并执行 `systemctl enable --now v2-core.service` |
| `--version VER` | 指定安装标签（如 `v0.0.1`），与 `--local` 互斥 |
| `-l` / `--local FILE` | 安装本地 ELF 二进制（跳过下载） |
| `-f` / `--force` | 强制重新安装 |
| `--port PORT` | 默认生成配置监听端口（默认 `443`） |
| `--protocol PROTO` | 默认生成协议：`vless`（默认）、`vmess`（WS+TLS）、`trojan` |
| `--domain DOMAIN` | 默认自签证书 SNI / CN（默认 `v2-core.local`） |
| `--no-enable` | 仅安装 systemd 单元，不自动执行 `systemctl enable --now` |
| `-c` / `--check` | 检查已安装版本与最新 Release |
| `--remove` | 停止、禁用并移除 `/usr/local/bin/v2-core` 与 systemd 单元（保留 `/etc/v2-core`） |
| `-h` / `--help` | 查看帮助 |

## 与官方 V2Ray 的路径隔离

同机可与官方 Go `v2ray` 并存，本脚本绝不修改官方路径：

| 项 | 官方 V2Ray | v2-core |
|---|---|---|
| 二进制 | `/usr/local/bin/v2ray` | `/usr/local/bin/v2-core` |
| 配置目录 | `/usr/local/etc/v2ray` | `/etc/v2-core` |
| 默认配置 | `/usr/local/etc/v2ray/config.json` | `/etc/v2-core/server.json` |
| 证书 / 私钥 | — | `/etc/v2-core/server.crt` / `/etc/v2-core/server.key` |
| systemd 单元 | `v2ray.service` / `v2ray@.service` | `v2-core.service` / `v2-core@.service` |
| 运行用户 / 家目录 | `nobody` | `v2core` / `/var/lib/v2-core` |

多实例支持：将额外配置放入 `/etc/v2-core/<name>.json` 后执行 `systemctl enable --now v2-core@<name>.service`。

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `V2_USER` | `v2core` | systemd `User=` / `Group=` |
| `V2_HOME_DIR` | `/var/lib/$V2_USER` | 运行目录基址 |
| `V2_PORT` | `443` | 监听端口 |
| `V2_PROTOCOL` | `vless` | 初始配置协议（`vless` / `vmess` / `trojan`） |
| `V2_DOMAIN` | `v2-core.local` | 自签证书 CN / SAN |
| `ARCHITECTURE` | 自动探测 | `amd64` / `arm64` / `armv7` / `386` |
| `V2_LIBC` | `gnu` | 设为 `musl` 下载静态 musl 产物（`v2ray-linux-amd64-musl`） |
| `FORCE_NO_ROOT=1` | 关 | 跳过自动 `sudo` |
| `FORCE_NO_SYSTEMD=1/2` | 关 | `1` 忽略检测；`2` 跳过所有 `systemctl` 命令 |
| `FORCE_NO_SELINUX=1` | 关 | 跳过 `chcon` |
| `ALL_PROXY` | 空 | 透传给 `curl` |
