# Linux 服务端 0→1

1. 用 **root**（或有 `sudo` 权限的用户）在 Linux + systemd 服务器上执行一键安装：

   ```bash
   bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
   ```

   如需自定义端口、协议或域名（例如 VMess + WS + TLS 监听 8443）：

   ```bash
   bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh) \
     --protocol vmess --port 8443 --domain your.domain.com
   ```

   脚本会自动完成：
   - 下载匹配架构的 `v2-core` 并校验 `SHA256SUMS` 与 ELF 头，安装至 `/usr/local/bin/v2-core`
   - 创建专用低权限系统用户 `v2core`（`/var/lib/v2-core`）
   - 使用内置 `v2-core tls cert` 生成 P-256 证书至 `/etc/v2-core/server.crt` 与 `/etc/v2-core/server.key`（`640`，属主 `v2core`），并输出 Merkle 证书链指纹 `CERT CHAIN SHA256 HASH`
   - 生成 `/etc/v2-core/server.json` 并通过 `v2-core test -c /etc/v2-core/server.json` 预检
   - 写入 `v2-core.service` 与 `v2-core@.service`，执行 `systemctl enable --now v2-core.service` 自动启动并加入开机自启

2. 放行防火墙与云安全组端口（默认 TCP 443）：

   ```bash
   # ufw
   ufw allow 443/tcp

   # firewalld
   firewall-cmd --permanent --add-port=443/tcp && firewall-cmd --reload
   ```

3. 如需替换为正式证书（如 Let's Encrypt）：

   ```bash
   cp /etc/letsencrypt/live/your.domain.com/fullchain.pem /etc/v2-core/server.crt
   cp /etc/letsencrypt/live/your.domain.com/privkey.pem /etc/v2-core/server.key
   chown v2core:v2core /etc/v2-core/server.crt /etc/v2-core/server.key
   chmod 640 /etc/v2-core/server.key
   systemctl restart v2-core.service
   ```

4. 检查服务状态与日志：

   ```bash
   v2-core version
   systemctl status v2-core.service
   journalctl -u v2-core.service -e
   ```

5. 下一步：打开客户端 [`v2-tui`](../client/tui.md)，填入安装结束时打印的 `Protocol`、`Port`、`Auth/UUID`、`TLS SNI` 以及（自签证书时的）`Cert Pin`。
