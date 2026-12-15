# v2-tool

Companion tooling for [`v2-core`](https://github.com/sysiphus27/v2-core)（100% 纯 Rust 复刻 `v2fly/v2ray-core` v5.57.2）。

## 服务端（Linux + systemd 一键安装自启动）

见 [`server/`](server/)。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
```

脚本会自动下载匹配架构的 `v2-core` 并校验 `SHA256SUMS`，生成随机 UUID 与自签 P-256 TLS 证书、写入 `/etc/v2-core/server.json`，安装 `v2-core.service` / `v2-core@.service` 并默认执行 `systemctl enable --now v2-core.service` 加入开机自启动。

## 客户端（路由分流 + TUI + Linux TUN / macOS utun）

见 [`client/`](client/)：终端启动器 **v2-tui**（Ratatui）、Shadowrocket `.conf` 规则分流编译、SOCKS5/HTTP、Linux TUN 与 macOS `utun`。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
~/.v2/bin/v2-tui
```

详细用法：[`client/tui.md`](client/tui.md)。系统流量背景：[`client/macos-utun.md`](client/macos-utun.md)。
