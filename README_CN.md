# irohnet

![irohnet — Your network. Your keys. Your rules. 基于 iroh QUIC 与 EasyTier 的私有零信任 Mesh VPN。](docs/images/irohnet-banner.jpg)

[English](README.md) | [简体中文](README_CN.md)

**拥有 Tailscale 级别的 NAT 穿透与一条命令入网体验——但零云端账号、零在线控制服务器。**

基于 [EasyTier](https://github.com/EasyTier/EasyTier)（`v2.7.2`）与
[iroh](https://github.com/n0-computer/iroh)（`v1.7.0`，在节点与入网握手中强制启用后量子混合密钥交换 `X25519MLKEM768`）构建的私有、默认拒绝（deny-by-default）Mesh VPN，适用于 macOS、Linux 与 Windows：整个控制面仅是一份由离线管理员签名的文件，通过 P2P Gossip 在全网安全同步。

## irohnet 解决什么问题？

主流 Mesh VPN 往往迫使你在三者之间妥协：

- **Tailscale / ZeroTier** 提供出色的 NAT 穿透与设备入网体验，但依赖第三方云端控制面与厂商账号。
- **Headscale / NetBird** 摆脱了厂商云，但需要你自行托管、升级并防护一台常驻在线的控制服务器与数据库——一旦控制服务器失陷，整个内网随之失控。
- **原生 WireGuard / Nebula** 不需要在线控制服务器，但原生 WireGuard 缺乏 NAT 穿透、动态邀请与策略下发；Nebula 仍依赖公网固定 IP 的 Lighthouse 以及手工分发证书和吊销列表。

**`irohnet` 在保留现代 Mesh 易用性的同时彻底消除了在线控制服务器。** 你只需离线保存一把 Ed25519 管理员密钥；成员名单、静态虚拟 IP、防火墙规则、子网路由与出口授权全部写入一份签名的 `bundle.signed` 文件。新设备通过一次性二维码、链接或 PSK 一键入网（`irohnet invite` / `irohnet join`），经由 P2P Gossip 自动同步配置与即时吊销，并基于 QUIC 穿透 NAT/CGNAT（直连受阻时自动回退到自建无状态中继）。即使中继服务器被完全攻破，攻击者也无法添加设备、伪造路由或解密流量。

| 能力对比 | Tailscale | Headscale | 原生 WireGuard | Nebula | **irohnet** |
|---|---|---|---|---|---|
| **无第三方云 / 账号依赖** | 否 | 是 | 是 | 是 | **是** |
| **无需常驻在线控制服务器 / 数据库** | 否 | 否 | 是 | 需 Lighthouse | **是（离线签名文件 + P2P Gossip）** |
| **支持多层 NAT / CGNAT 穿透** | 是（DERP） | 是（DERP） | 需手动端口映射 | 打洞 + 中继节点 | **是（QUIC 打洞 + 无状态中继）** |
| **一次性二维码 / 链接一键入网** | 是（SSO） | CLI + 登录 | 否（手工配密钥/IP） | 否（手工签发证书） | **是（`irohnet invite` / `join`）** |
| **无需逐台 SSH 即可实时吊销节点** | 是 | 是 | 否 | 需手动推送黑名单 | **是（P2P Gossip + 立即断开 QUIC）** |
| **服务器失陷无法加节点或解密** | 是（需 Tailnet Lock） | 否（控制服务器可加节点） | 不适用 | 是 | **是（仅离线管理员 Ed25519 密钥有效）** |
| **后量子混合密钥交换** | 是（两端均需 v1.106+） | 是（0.29.8+，客户端 v1.106+） | 仅手工配置 PSK | 否 | **强制启用（`X25519MLKEM768`）** |

*如果你需要托管 SSO/OAuth 且不介意使用云端或在线控制服务器，Tailscale 或 Headscale 非常合适。如果你追求零账号、零在线控制面攻击面、离线密钥主权以及全自托管 NAT 穿透，`irohnet` 正是为此而生。*

## 核心特性

- **默认拒绝的身份与策略**：每台设备由独立的 Ed25519 iroh 密钥标识（支持 `0600` 及 Linux root 所属 `0640`/`0440` 组只读权限）。成员列表、静态虚拟 IPv4、端口访问策略、子网路由与出口节点授权统一封装在离线管理员签名的 Bundle 中，并通过持久化单调递增 `serial` 防止回滚重放。
- **Fail-Closed 网格守卫（`MeshGuard`）**：不依赖 EasyTier 节点层作为安全边界。`easytier-iroh` 内的 `MeshGuard` 在每条隧道的入站与出站方向强制执行类 WireGuard 的加密密钥路由（源/目的 IP 严格绑定已验证的远端 Ed25519 公钥）、包类型白名单、分片丢弃、默认拒绝端口策略与有界状态连接跟踪（Conntrack），并在成员吊销时通过 `irohnet/bundle/1` 同步立即断开活跃 QUIC 连接（关闭码 `0x1003`）。
- **面向大中型网格的可扩展架构**：
  - *按策略范围建链*：仅向签名策略允许互通的邻居拨号，策略变更时实时热更新连接（无策略关系的节点显示为 `policy-isolated`）。
  - *按需懒拨号与空闲隧道上限*：正在传输真实数据流量的活跃隧道不设上限、绝不驱逐；当策略允许的对端数超过 `max_inactive_tunnels`（或设为 `tunnel_mode = "lazy"`）时，首包触发建链并重放初始突发数据包，通过 4 代 / 4 层 MGLRU 仅限制无真实数据流动（仅控制面开销）的空闲备用隧道数量并自动回收超时隧道（`0x1006`）。
  - *动态二进制前缀树 Kademlia Gossip*：Bundle 同步按已知成员数 $N$ 自动缩放桶宽，以 $O(\log N)$ 连接完成全网扩散，并结合退避故障转移与随机反熵对端。
- **零手工拷贝入网与自主引导**：支持一次性二维码/链接及免交互 PSK 批量邀请（`irohnet invite` / `irohnet join`），多并发邀请通过跨进程文件锁防 `serial`/IP 冲突。新入网设备启动后直接通过 `irohnet/bundle/1` 临时准入通道向任意在线节点出示管理员签名的新版 Bundle（独立 4 并发池、3 秒超时、令牌桶限流、60 秒负冷却、验签与成员校验前零信息泄露），校验通过后即刻入网并自动向全网扩散。
- **私有 NAT 穿透、自建中继与局域网 mDNS**：采用 iroh `presets::Minimal` 模式——完全禁用 n0 公共 DNS/pkarr 发现与公共默认中继；支持跨 NAT/CGNAT 的 UDP 直连打洞、局域网 mDNS（默认 `listen`，局域网服务器可设为 `advertise`，也可设为 `off`，`relay_only` 时强制关闭），以及强制 `iroh-relay-v3`、白名单、可选 Bearer Token 鉴权和中继变更自动重连的自托管 `iroh-relay 1.7.0`。
- **多网格、多身份与 Tailscale 和平共存**：默认使用 `10.77.0.0/16` 并排除 `100.64.0.0/10`；支持 Linux `irohnet@.service` 多网并发、单进程 `extra_key_paths` 多身份共享 TUN、运行时 `/etc` 只读（`StateDirectory`）以及支持层级点分主机名、回环或虚拟 TUN IP 监听的权威网格 DNS（`dns_tld` 默认继承 `network_name`）。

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

- **`easytier-core` / `easytier`（极简上游接口层）**：仅添加通用的 `NativeExternalTransport` 外部传输扩展点、`AllowedTunnelTypes` 隧道准入闸门（网格模式下限定为 `["iroh"]`）、多身份共享子网 TUN 支持与待准入连接防误清理保护；未注册外部传输时与上游 EasyTier 行为完全一致。
- **`easytier-iroh/`（独立 workspace crate 与 `irohnet` 可执行文件）**：
  - `key_store` / `key_encrypt`：`0600`（及 Linux root 所属 `0640`/`0440`）设备与管理员 Ed25519 密钥存储、`fstat`/NTFS DACL 权限校验、可选 Argon2id + XChaCha20-Poly1305 口令加密 `admin.key` 以及守护进程互斥锁。
  - `endpoint` / `path_selector` / `admission`：`presets::Minimal` 端点、`MeshPathSelector`（防止 TUN-in-TUN 路由环路与误用 Tailscale 隧道）与 `EndpointHooks` 准入白名单。
  - `framing` / `tunnel` / `listener` / `connector`：基于 iroh QUIC Datagram 的 EasyTier `Tunnel` 实现，超 MTU 数据包自动回退至按需开启的单向 QUIC 流。
  - `bundle` / `bundle_store` / `bundle_sync` / `registry`：严格 Ed25519 签名 Bundle、`.serial` 防回滚持久化、`irohnet/bundle/1` 节点间同步与即时吊销连接注册表。
  - `policy` / `conntrack` / `packet_parse` / `guard`：默认拒绝策略编译器、有界回包状态跟踪、严格 IPv4/L4 解析器与 fail-closed 隧道守卫。
  - `dns` / `status`：签名 Bundle 驱动的 UDP + TCP 权威网格 DNS（`<name>.mesh`、`A`/`AAAA`/`PTR`，支持通过 `[[dns.delegations]]` 将子域和反向解析区委托给已入网设备并转发 UDP/TCP 查询及 RFC 2136 动态更新）以及无密钥只读状态查询（`irohnet status` / `meshctl status`）。

详细架构、调用链与威胁模型请参阅 [docs/ARCHITECTURE-NOTES.md](docs/ARCHITECTURE-NOTES.md) 与 [SECURITY.md](SECURITY.md)。

## 快速开始

需要 Rust `1.95`（见 [rust-toolchain.toml](rust-toolchain.toml)）。

```sh
cargo build --release -p easytier-iroh --bin irohnet
```

### 1. 离线生成管理员签名密钥（切勿存放在普通节点上）

```sh
irohnet bundle keygen --out admin.key --encrypt
# 省略 --encrypt 可生成未加密的 0600 密钥，或后续原地加密已有密钥：
# irohnet bundle encrypt-key --admin-key admin.key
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
# 运行时只读查询状态（macOS 本地 admin 用户免 sudo；Linux 需 sudo 或加入 irohnet 组；Windows 需管理员 PowerShell）：
irohnet status
```

### 5. 使用一次性邀请链接 / 二维码或 PSK 批量快速加入新设备

网格初始化完成后，后续新增电脑或服务器无需再手动拷贝公钥或签名 Bundle。在持有离线 `admin.key` 与 `bundle.toml` / `bundle.signed` 的管理员机器上运行（多并发邀请自动通过文件锁串行化）：

```sh
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle ~/.config/irohnet-admin/bundle.signed \
  --name macbook-air \
  --tag workstations
```

该命令会启动一个临时的一次性 iroh QUIC 端点（`irohnet/enroll/1`），生成 128 位随机一次性令牌（默认 10 分钟过期，带外 `IROHNET_INVITE_PSK` / `--psk-file` 批量模式默认 24 小时），在终端显示二维码（深色终端可加 `--invert-qr`）和加入命令（通过 `-` 从 stdin 读入链接可避免密钥出现在 `ps` 与历史记录中）：

```sh
printf '%s\n' 'irohnet://invite/...' | sudo irohnet join -
# Linux 一键系统服务部署（自动配置只读 /etc/irohnet 与 /var/lib/irohnet）：
printf '%s\n' 'irohnet://invite/...' | IROHNET_INVITE_PSK="$JOIN_PSK" sudo -E irohnet join --system irohnet -
```

新设备通过 QUIC TLS 1.3 证明其 `device.key` 所有权；支持单次交互确认与带外 PSK 批量邀请（`--psk` + `--max-uses`），支持直接就地更新 `bundle.signed` 且并发 `irohnet invite` 通过文件锁自动串行化。Linux 设备可使用 `sudo irohnet join --system irohnet '...'` 一键完成系统用户与只读 `/etc/irohnet` 部署。新设备启动后无需手动拷贝 `bundle.signed` 到旧节点，会自动通过 `irohnet/bundle/1` 向任意在线节点出示签名 Bundle 完成自助入网与全网同步。

## 运维与进阶文档

- **自建 `iroh-relay` 指南**：[docs/RELAY.md](docs/RELAY.md) 与 [deploy/relay/](deploy/relay/)
- **网格 DNS（`<name>.<network>` 与 macOS / `systemd-resolved` / Windows NRPT）**：[docs/DNS.md](docs/DNS.md)
- **子网路由与出口节点（签名授权）**：[docs/ROUTES.md](docs/ROUTES.md)
- **macOS/Linux 安装、多网/多身份、按需懒拨号与升级运维**：[docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Windows 支持（Wintun、命名管道与 NRPT）**：[docs/WINDOWS.md](docs/WINDOWS.md)
- **安全模型与模糊测试（Fuzzing）**：[SECURITY.md](SECURITY.md) 与 [fuzz/](fuzz/)

## 测试与检查

```sh
cargo test -p easytier-iroh
cargo fmt --all -- --check
cargo clippy -p easytier-iroh --all-targets --no-deps -- -D warnings
```

## 致谢上游与开源协议

`irohnet` 分叉自优秀的开源项目 [EasyTier](https://github.com/EasyTier/EasyTier) `v2.7.2`，并沿用相同的开源协议（[LICENSE](LICENSE)）。向 EasyTier 社区以及 iroh 团队致敬！我们在 `easytier-core` / `easytier` 中引入的通用外部传输扩展点保持零新增依赖，便于后续向上游 EasyTier 提交 PR。
