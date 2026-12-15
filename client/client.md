# 客户端 0→1（SOCKS5 / HTTP）

1. 从 [`sysiphus27/v2-core` Releases](https://github.com/sysiphus27/v2-core/releases) 下载匹配本机的二进制：

   | 平台 | 资产名 |
   |---|---|
   | Linux x86_64 | `v2ray-linux-amd64` |
   | Linux ARM64 | `v2ray-linux-arm64` |
   | macOS Apple Silicon | `v2ray-darwin-arm64` |
   | macOS Intel | `v2ray-darwin-amd64` |

   ```bash
   curl -fL -o v2ray https://github.com/sysiphus27/v2-core/releases/latest/download/v2ray-linux-amd64
   chmod +x v2ray
   ./v2ray version
   ```

2. 拷贝 [examples/client.v5.json](examples/client.v5.json)，修改 `address`、`port`、`uuid`、`server_name`（自签证书时加入 `pinned_peer_certificate_chain_sha256` 与 `allow_insecure_if_pinned_peer_certificate: true`）。

3. 校验并启动客户端：

   ```bash
   ./v2ray test -c client.v5.json
   ./v2ray run -c client.v5.json
   ```

4. 验证代理连通：

   ```bash
   curl -x socks5h://127.0.0.1:1080 https://www.google.com
   ```

如需系统级全流量接管（Linux TUN / macOS `utun`）与 Shadowrocket 规则分流，推荐使用 [`v2-tui`](tui.md) 或参考 [macos-utun.md](macos-utun.md)。
