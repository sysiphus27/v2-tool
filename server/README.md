# 服务端（Linux + systemd）

何时用：在 Linux + systemd 上一键安装 `v2-core` 服务端、生成证书与配置、注册并启用 `v2-core.service` 开机自启动服务。客户端装法见 [`../client/`](../client/)。

1. 安装脚本、旗标、路径对照、环境变量：[install.md](install.md)
2. 服务端配置与防火墙指南：[server.md](server.md)

一步安装并加入自启动服务：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
```

示例配置：
- [examples/server.json](examples/server.json)（VLESS + TLS，默认）
- [examples/server-vmess.json](examples/server-vmess.json)（VMess + WS + TLS）
- [examples/server-trojan.json](examples/server-trojan.json)（Trojan + TLS）
