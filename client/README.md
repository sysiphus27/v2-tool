# 客户端

终端启动器 **v2-tui**（Ratatui）：自动从 [`sysiphus27/v2-core`](https://github.com/sysiphus27/v2-core) 下载匹配本机的 `v2ray` 并校验 `SHA256SUMS`、将表单与 Shadowrocket `.conf` 分流规则编译为 V2Ray V5 JSON（`~/.v2/client.v5.json`），并通过系统 `sudo` 安全拉起 `v2ray run` 创建 Linux TUN 或 macOS `utun`。

## 界面结构

两个 Tab：`1 Config` / `2 Run`。Start 成功后自动切到 `Run`。

- **Config**：填写连接（`VLESS` / `VMess` / `Trojan` / `Shadowsocks` + `TCP`/`WS`/`gRPC`/`HTTPUpgrade`/`H2`/`QUIC` + `TLS`/`uTLS`）、TUN/utun 参数、Shadowrocket 规则（`off` / `local` / `url`）与高级项。
- **Run**：展示连接状态（`STOPPED` / `STARTING` / `CONNECTED` / `ERROR`）、PID、运行时长、1Hz 实时 **TUN 出/入速率与 60s sparkline**、`v2ray run` 环形日志，支持 `Stop` / `Restart` / `Clear log`。

完整字段、路由与 sudo 说明见 [tui.md](tui.md)。

## 安装 / 打开（不需要 Rust）

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
~/.v2/bin/v2-tui
```

默认安装至 `~/.v2/bin/v2-tui`，可通过 `V2_TUI_TAG` / `V2_TUI_DIR` 自定义。面向 **macOS / Linux**（无 Windows TUN）。

## 最短路径

1. 服务端已按 [`../server/`](../server/) 安装启动。
2. 打开 `~/.v2/bin/v2-tui`，首次会自动从 [`v2-core Releases`](https://github.com/sysiphus27/v2-core/releases) 下载 `~/.v2/bin/v2ray` 并校验 SHA256。
3. 在 `Config` 填写：`protocol`、`server`（如 `203.0.113.10:443`）、`auth / uuid`、`tls.sni`；若服务端是自签证书，填入安装脚本输出的 `tls.certHash`（Merkle SHA-256 指纹）。
4. **TUN**：macOS 默认 `utun123`，Linux 默认 `v2tun0`；将 `ipv4Exclude` 改为**服务器公网 IP/32**（勿保留占位符）。
5. 路由分流按需选 `off` / `local` / `url`（支持 Shadowrocket `.conf`）。
6. **Save** → **Start**（按提示输入一次 sudo 密码）→ 在 `Run` 查看 `CONNECTED` 与实时 TUN 速率。

手写配置与纯 SOCKS5/HTTP：[client.md](client.md)。macOS `utun` 细节：[macos-utun.md](macos-utun.md)。示例配置：[examples/client.v5.json](examples/client.v5.json)、[examples/client-linux-tun.v5.json](examples/client-linux-tun.v5.json)、[examples/client-macos-utun.v5.json](examples/client-macos-utun.v5.json)。
