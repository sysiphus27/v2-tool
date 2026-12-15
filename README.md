# v2-tool

[`v2-core`](https://github.com/sysiphus27/v2-core) 配套部署与客户端工具集，包含 Linux systemd 服务端一键安装脚本，以及支持路由分流与 Linux TUN / macOS `utun` 的终端客户端 `v2-tui`。

---

## 服务端安装（Linux + systemd）

一键下载 `v2-core`、生成证书与配置、注册并启用 `v2-core.service` 开机自启动：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
```

常用参数与管理：

```bash
# 指定协议（vless / vmess / trojan）与端口
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh) --protocol vless --port 443

# 查看服务状态与日志
systemctl status v2-core.service
journalctl -u v2-core.service -f

# 卸载服务端
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh) --remove
```

更多说明见 [`server/`](server/)。

---

## 客户端安装（macOS / Linux）

### 方式一：一键安装预编译二进制（推荐，无需 Rust）

支持 Linux（`amd64` / `arm64`）与 macOS（Apple Silicon / Intel）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
~/.v2/bin/v2-tui
```

### 方式二：从源码安装

需要 Rust 1.85+：

```bash
git clone https://github.com/sysiphus27/v2-tool.git
cd v2-tool
cargo install --path client/tui
v2-tui
```

### 快速上手

1. 运行 `v2-tui`，首次启动会自动下载并校验 `v2-core` 二进制；
2. 在 **Config** 页填入服务端输出的协议、地址端口、UUID/密码、SNI 及证书指纹；
3. 按需开启 **TUN / utun** 与 Shadowrocket `.conf` 路由分流；
4. 选择 **Save → Start**（TUN 模式按提示输入一次 `sudo` 密码），在 **Run** 页查看状态、速率与日志。

更多说明见 [`client/tui.md`](client/tui.md) 与 [`client/`](client/)。
