# macOS `utun` 与 Linux TUN（系统级隧道）

`v2-core` 原生内置了跨平台用户态协议栈（`etherparse` UDP 快路径 + `smoltcp` TCP 协议栈）：
- **macOS (`darwin`)**：原生通过 `AF_SYSTEM` / `com.apple.net.utun_control` 创建 `utun<N>`，自动处理 4 字节协议族帧头、通过 `SIOCSIFMTU` / `SIOCAIFADDR` / `AF_ROUTE` (`RTM_ADD`) 写入地址与拆分路由，并通过出站 `socketSettings.bindToDevice: "auto"` 自动调用 `IP_BOUND_IF` / `IPV6_BOUND_IF` 绑定物理默认网卡（拒绝 `utun*`），防止直连或服务器流量回环。
- **Linux**：原生打开 `/dev/net/tun`（`IFF_TUN | IFF_NO_PI`），自动配置 MTU、IP 地址与路由表，退出时自动清理路由并释放网卡。

## macOS `utun` 关键注意事项

1. **网卡名必须为 `utun` + 数字**（如 `utun123`），不可写成 `v2tun0`。
2. **`ipv4Exclude` 必须填入服务器公网 IP/32**：`v2-tui` 会从默认路由中自动减去 `ipv4Exclude` 以及规则文件中的 `skip-proxy` / `bypass-tun` 网段，并在 macOS 上强制展开 `0.0.0.0/0` 为 `1.0.0.0/8 .. 128.0.0.0/1`、绝不写入 `0.0.0.0/8`（避免 XNU `IP_BOUND_IF` 触发 `ENETUNREACH`）。
3. **可选 DNS 磁铁（`V2RAY_TUN_DARWIN_DNS_MAGNET=1`）**：启用后 `v2-core` 会在启动前备份物理网卡原有 DNS，将其指向 RFC 2544 磁铁地址 `198.18.0.2` 并添加 `/32` `utun` 主机路由；收到 `SIGINT` / `SIGTERM` / `SIGHUP` 退出时自动恢复原 DNS 或 DHCP。
4. **需要 `sudo` 提权**：配置网卡与路由由操作系统要求提权。按 `Ctrl+C`（`SIGINT`）退出后，`ifconfig utun123` 应立即消失且不留半残网卡。

## 手动启动示例

```bash
# macOS
sudo v2ray run -c client/examples/client-macos-utun.v5.json

# 检查网卡
ifconfig utun123

# Linux
sudo v2ray run -c client/examples/client-linux-tun.v5.json

# 检查网卡
ip addr show v2tun0
```

> 注：ICMP / `ping` 不进入代理隧道，请使用 `curl` 或浏览器验证连通性。
