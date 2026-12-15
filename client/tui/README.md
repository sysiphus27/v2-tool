# v2-tui

`v2-tool` 里的终端启动器（Ratatui），不是第二套代理内核：下载官方 `v2-core`（`v2ray`）、将 Shadowrocket 风格 `.conf` 编译并写入 `~/.v2/client.v5.json`，再经系统 `sudo` 启动 `v2ray run -c ~/.v2/client.v5.json`。

日常使用请跑安装脚本（不需要 Rust）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
```

## 构建 / 运行

在本目录：

```bash
cargo run --release
```

或从仓库根目录：

```bash
cargo install --path client/tui
```

需要 Rust 1.85+。面向 macOS / Linux；没有 Windows TUN。

## 注意

- **Start TUN 需要 sudo**（macOS `utun` / Linux TUN）。`v2-tui` 保持普通用户，只对 `~/.v2/bin/v2ray` 走系统 `sudo`。密码只走 stdin 并立即清零，不写磁盘。
- Run 速率是 TUN 网卡 ifstats（标 **TUN 出/入**），不是代理隧道线字节。开启路由分流时计数含后来的 DIRECT/REJECT。缺网卡 / Stop 之后显示 `—`。
