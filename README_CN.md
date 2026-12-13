# irohnet

![irohnet — Your network. Your keys. Your rules. 基于 iroh QUIC 与 EasyTier 的私有零信任 Mesh VPN。](docs/images/irohnet-banner.jpg)

[English](README.md) | [简体中文](README_CN.md)

基于 [EasyTier](https://github.com/EasyTier/EasyTier)（`v2.7.1`）与
[iroh](https://github.com/n0-computer/iroh)（`v1.7.0`，默认启用后量子混合密钥交换 `X25519MLKEM768`）构建的私有、默认拒绝（deny-by-default）Mesh VPN，适用于 macOS 与 Linux：保留 EasyTier 的 TUN/utun、路由与用户态代理能力，同时引入 iroh 作为原生 QUIC 传输层，并以离线管理员签名的配置包作为唯一信任边界。

## 核心特性

- **默认拒绝的身份与策略**：每台设备由独立的 Ed25519 iroh 密钥标识（密钥文件强制 `0600` 权限）。成员列表、静态虚拟 IPv4、端口访问策略、子网路由与出口节点授权统一封装在离线管理员签名的 Bundle 中，并通过持久化单调递增 `serial` 防止回滚重放。
- **Fail-Closed 网格守卫（`MeshGuard`）**：不依赖 EasyTier 节点层作为安全边界。`easytier-iroh` 内的 `MeshGuard` 在每条隧道的入站与出站方向强制执行类 WireGuard 的加密密钥路由（源/目的 IP 严格绑定已验证的远端 Ed25519 公钥）、包类型白名单、分片丢弃、默认拒绝端口策略与有界状态连接跟踪（Conntrack），并在成员吊销时通过 `irohnet/bundle/1` 同步立即断开活跃 QUIC 连接（关闭码 `0x1003`）。
- **私有 NAT 穿透与自建中继**：采用 iroh `presets::Minimal` 模式——完全禁用 n0 公共 DNS/pkarr 发现与公共默认中继。支持跨 NAT/CGNAT 的 UDP 直连打洞，并提供自托管 `iroh-relay 1.7.0` 模板，强制 `iroh-relay-v3`、设备白名单（`[access] allowlist`）与限速。
- **与 Tailscale 和平共存**：默认使用 `10.77.0.0/16` 网段，在 iroh 底层路径选择中排除 Tailscale 网段（`100.64.0.0/10`），并在回环端口 `127.0.0.1:10053` 运行由签名 Bundle 驱动的权威 `.mesh` DNS 服务（配合 macOS `/etc/resolver/mesh`），完全不干扰 `100.100.100.100` 与 `*.ts.net`。

## 架构概览

### 架构视频介绍（建议开启声音）

https://github.com/user-attachments/assets/7c702b4d-3420-4cc7-b54a-97275bb03057

![irohnet 网络拓扑与零信任架构：离线 Ed25519 控制面、一次性二维码入网、P2P Bundle 同步、加密 QUIC 底层传输、签名授权子网与出口路由以及 Fail-Closed MeshGuard。](docs/images/irohnet-architecture.jpg)

### 交互式动画图解指南

![irohnet 14 章节动画指南 18 秒预览](docs/animation/irohnet-readme-preview.gif)

[14 章节交互式离线播放器（下载后用浏览器打开）](docs/animation/irohnet-walkthrough.html) · [14 章节动画 SVG](docs/animation/irohnet-explainer.svg) · [四幕总览动画 SVG](docs/images/irohnet-overview.svg) · [章节缩略图总览](docs/animation/irohnet-chapter-contact-sheet.png) · [文字脚本](docs/animation/CHAPTERS.md) · [快速参考](docs/animation/SETUP-REFERENCE.md)

### 公钥与虚拟 IP 如何协同工作

`irohnet` 在**底层连接上只用公钥**，在**隧道内部提供虚拟私有 IP**：

- **设备之间（底层传输）**：`irohnet` 严格按设备的 Ed25519 公钥（`iroh://<endpoint_id>`）建立连接，无需配置设备的真实公网、Wi-Fi 或蜂窝网络 IP——NAT 穿透与中继回退完全由 iroh 基于公钥完成。
- **隧道内部（应用层叠加网络）**：常规应用（`ssh`、macOS 屏幕共享、浏览器、`ping`）只能访问 IP 或域名，无法直接拨号 iroh 公钥。签名 Bundle 为每台设备分配一个 `10.77.0.0/16` 内的**虚拟** IPv4（类似 Tailscale 的 `100.x.y.z`）以及 `<name>.mesh` 域名，并由 `MeshGuard` 将每个虚拟 IP 与其所属的 Ed25519 公钥严格绑定：

```text
ssh mac-intel.mesh
  -> 本地网格 DNS 解析 mac-intel.mesh -> 虚拟 IP 10.77.0.2
  -> 操作系统将数据包发入 utun/tun0 (10.77.0.0/16)
  -> irohnet 按签名 Bundle 将 10.77.0.2 映射到 mac-intel 的 Ed25519 公钥
  -> iroh 通过加密 QUIC 隧道直连或经中继送达该公钥
  -> mac-intel 的 MeshGuard 校验数据包源 IP 与对端 Ed25519 公钥一致后放行
```

### 模块组成

- **`easytier-core` / `easytier`（极简上游接口层）**：仅添加通用的 `NativeExternalTransport` 外部传输扩展点与 `AllowedTunnelTypes` 隧道准入闸门（网格模式下限定为 `["iroh"]`）。未注册外部传输时与上游 EasyTier 行为完全一致，全部 2089 项上游测试保持通过。
- **`easytier-iroh/`（独立 workspace crate 与 `irohnet` 可执行文件）**：
  - `key_store`：`0600` 设备与管理员 Ed25519 密钥存储、`fstat` 权限校验与守护进程互斥锁。
  - `endpoint` / `path_selector` / `admission`：`presets::Minimal` 端点、`MeshPathSelector`（防止 TUN-in-TUN 路由环路与误用 Tailscale 隧道）与 `EndpointHooks` 准入白名单。
  - `framing` / `tunnel` / `listener` / `connector`：基于 iroh QUIC Datagram 的 EasyTier `Tunnel` 实现，超 MTU 数据包自动回退至按需开启的单向 QUIC 流。
  - `bundle` / `bundle_store` / `bundle_sync` / `registry`：严格 Ed25519 签名 Bundle、`.serial` 防回滚持久化、`irohnet/bundle/1` 节点间同步与即时吊销连接注册表。
  - `policy` / `conntrack` / `packet_parse` / `guard`：默认拒绝策略编译器、有界回包状态跟踪、严格 IPv4/L4 解析器与 fail-closed 隧道守卫。
  - `dns` / `status`：签名 Bundle 驱动的回环权威 DNS（`<name>.mesh`）以及无密钥只读 Unix 套接字状态查询（`irohnet status` / `meshctl status`）。

详细架构、调用链与威胁模型请参阅 [docs/ARCHITECTURE-NOTES.md](docs/ARCHITECTURE-NOTES.md) 与 [SECURITY.md](SECURITY.md)。

## 快速开始

需要 Rust `1.95`（见 [rust-toolchain.toml](rust-toolchain.toml)）。

```sh
cargo build --release -p easytier-iroh --bin irohnet
```

### 1. 离线生成管理员签名密钥（切勿存放在普通节点上）

```sh
irohnet bundle keygen --out admin.key
```

### 2. 在每台设备上初始化设备密钥

```sh
sudo irohnet init --key /etc/irohnet/device.key
```

### 3. 编写并离线签名 Bundle

创建 `bundle.toml`（包含成员、虚拟 IP、自建中继与策略规则），然后离线签名与校验：

```sh
irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
irohnet bundle verify --admin-pubkey "$(cat admin.pub)" --in bundle.signed
```

### 4. 配置并启动节点

参考模板 [deploy/macos/node.toml.example](deploy/macos/node.toml.example) 配置 `/etc/irohnet/node.toml`，查看并启动：

```sh
irohnet info --config /etc/irohnet/node.toml
sudo irohnet up --config /etc/irohnet/node.toml
# 运行时非 root 查询状态：
meshctl status
```

### 5. 使用一次性邀请链接 / 二维码快速加入新设备

网格初始化完成后，后续新增电脑或服务器无需再手动拷贝公钥或配置文件。在持有离线 `admin.key` 与 `bundle.toml` 的管理员机器上运行：

```sh
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle-toml ~/.config/irohnet-admin/bundle.toml \
  --name macbook-air \
  --tag workstations
```

该命令会启动一个临时的一次性 iroh QUIC 端点（`irohnet/enroll/1`），生成 128 位随机一次性令牌（默认 10 分钟过期），在终端显示二维码（深色终端可加 `--invert-qr`）和加入命令：

```sh
sudo irohnet join 'irohnet://invite/...'
```

新设备通过 QUIC TLS 1.3 证明其 `device.key` 所有权；管理员终端确认 `[y/N]` 后，离线 `admin.key` 自动递增 `serial` 并签名回传；新设备验签通过后自动生成 `device.key`、`bundle.signed` 与 `node.toml`。

## 运维与进阶文档

- **自建 `iroh-relay` 指南**：[docs/RELAY.md](docs/RELAY.md) 与 [deploy/relay/](deploy/relay/)
- **网格 DNS（`<name>.mesh` 与 `/etc/resolver/mesh`）**：[docs/DNS.md](docs/DNS.md)
- **子网路由与出口节点（签名授权）**：[docs/ROUTES.md](docs/ROUTES.md)
- **macOS/Linux 安装、日志轮转与升级运维**：[docs/OPERATIONS.md](docs/OPERATIONS.md)
- **安全模型与模糊测试（Fuzzing）**：[SECURITY.md](SECURITY.md) 与 [fuzz/](fuzz/)

## 测试与检查

```sh
cargo test -p easytier-iroh
cargo fmt --all -- --check
cargo clippy -p easytier-iroh --all-targets --no-deps -- -D warnings
```

## 致谢上游与开源协议

`irohnet` 分叉自优秀的开源项目 [EasyTier](https://github.com/EasyTier/EasyTier) `v2.7.1`，并沿用相同的开源协议（[LICENSE](LICENSE)）。向 EasyTier 社区以及 iroh 团队致敬！我们在 `easytier-core` / `easytier` 中引入的通用外部传输扩展点保持零新增依赖，便于后续向上游 EasyTier 提交 PR。
