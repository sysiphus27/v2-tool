# 终端界面启动器（`v2-tui`）

`v2-tui` 是 [`v2-tool`](https://github.com/sysiphus27/v2-tool) 中的终端启动器（参考 `hy-tui` 交互设计）：自动下载并校验 [`v2-core`](https://github.com/sysiphus27/v2-core) 二进制、将表单与 Shadowrocket `.conf` 路由编译为 `~/.v2/client.v5.json`，然后通过系统 `sudo` 启动 `v2ray run -c ~/.v2/client.v5.json`。

两个 Tab：`1 Config` / `2 Run`。Start 成功后切到 `Run`。按 `1` / `2` 或 `Tab` 切换，`Esc` / `Ctrl+C` 退出。

---

## 1. 安装与运行

面向 **macOS / Linux**（无 Windows TUN）。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
~/.v2/bin/v2-tui
```

从源码编译：

```bash
git clone https://github.com/sysiphus27/v2-tool.git
cd v2-tool/client/tui
cargo run --release
```

---

## 2. 自动下载 `v2-core`

首次启动若 `~/.v2/bin/v2ray` 不存在，TUI 自动按本机 OS/CPU 从 `sysiphus27/v2-core` 最新 GitHub Release 下载匹配资产（如 `v2ray-linux-amd64`、`v2ray-darwin-arm64`），对照 `SHA256SUMS` 校验通过后以 `0755` 原子写入 `~/.v2/bin/v2ray`。

校验失败或无网络时绝不覆盖已有文件；随时可用底栏 **Update v2ray** 重试，或在「高级」中填写自定义 **v2ray path**。

---

## 3. Config 表单说明

分组：**[连接]** / **[TUN]** / **[路由]** / **[高级]**（默认折叠）。`↑`/`↓` 移动，文本框直接编辑，开关/枚举用 `Space` 或 `Enter` 切换。底栏：**Save** / **Start** / **Update v2ray**。

1. **连接**：
   - `protocol`：`vless` / `vmess` / `trojan` / `shadowsocks`
   - `server`：`IP或域名:端口`（如 `203.0.113.10:443`）
   - `auth / uuid`：UUID（VLESS/VMess）或密码（Trojan/Shadowsocks）
   - `transport`：`tcp` / `ws` / `grpc` / `httpupgrade` / `h2` / `quic`
   - `TLS`：默认开启；`tls.sni` 填写证书域名；若使用服务端自签证书，填入安装脚本输出的 `tls.certHash`（64 位十六进制或 Base64 Merkle SHA-256 指纹，V5 安全钉扎）。
2. **TUN / utun**：
   - `name`：macOS 默认 `utun123`（必须 `utun`+数字），Linux 默认 `v2tun0`
   - `address.ipv4`：默认 `100.100.100.101/30`
   - `ipv4Exclude`：**务必**填入服务器公网 IP/32，防止连服务器的流量回环进隧道
   - `write route:`：默认开启，自动计算拆分路由写入 `services.tun.routes`（macOS 自动剥离 `0.0.0.0/8`，不写 `::/0`）；关闭则只建网卡不加路由
   - `mtu`：默认 `1500`；`sniffing`：默认开启（`http`/`tls`/`quic` 嗅探以支持域名分流）
3. **路由（Shadowrocket `.conf` 分流）**：
   - `(•) off`：不启用规则分流，全流量走代理
   - `( ) local`：指向本地 `.conf` 文件路径
   - `( ) url`：粘贴 **HTTPS** 规则地址（拒绝 `http://`，上限 8 MiB），Start 时下载到 `~/.v2/route.conf`
   - 支持 `[General]`（`skip-proxy`、`bypass-tun`、`tun-excluded-routes`）与 `[Rule]`（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`FINAL`），按从上到下顺序编译进 `client.v5.json` 的 `router.rule`，并自动将 `skip-proxy` / `bypass-tun` 网段合并进 TUN 排除列表。
   - 若规则几乎全为 `RULE-SET`（如 `lazy.conf`），顶栏黄字提示 **「这份规则 v2ray 用不了」** 但不阻止启动。
4. **高级**（折叠）：`transport path`、`uTLS fingerprint`（如 `chrome_auto`/`firefox_auto`/`safari_auto`/`randomized`）、`ss method`、`socks5.listen`、`http.listen`、`address.ipv6`、`geoip.dat path`、`darwin DNS magnet`、`v2ray path`。

---

## 4. sudo 提权、速率监控与安全退出

- **最小权限**：TUI 本身以普通用户运行，仅对 `v2ray run -c ~/.v2/client.v5.json` 走系统 `sudo -n` / `sudo -S`。密码仅写入 sudo stdin 一次并立即 `zeroize` 清零，不落盘、不进日志，连错 3 次中止。
- **TUN 速率（1 Hz）**：Linux 读 `/sys/class/net/<name>/statistics/{rx,tx}_bytes`，macOS 读 `getifaddrs` `AF_LINK` `ifi_{i,o}bytes`。停止或网卡不存在时显示 `—`。
- **优雅停止与单实例锁**：`Stop` / 退出时发送 `SIGINT`（超时再 `SIGTERM`，绝不 `SIGKILL`），确保 `v2-core` 清理路由、销毁 `tun`/`utun` 并恢复 macOS DNS。`~/.v2/tui.lock`（`flock`）防止多开误停，`~/.v2/v2ray.pid` 支持异常退出后重开自动接管。

---

## 5. 本机数据目录

```
~/.v2/
  bin/v2ray        # 自动下载并 SHA256 校验后的 v2-core 二进制 (0755)
  client.v5.json   # TUI 编译生成的 V2Ray V5 配置 (0600)
  tui.json         # TUI 表单与路由模式缓存 (0600，不含 sudo 密码)
  route.conf       # url 模式下载的 Shadowrocket 规则 (0600)
  v2ray.pid        # 运行中的 v2ray PID (0600)
  tui.lock         # 单实例文件锁 (0600)
```
