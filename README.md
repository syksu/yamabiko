# yamabiko（Linux amd64 CLI 自用版）

基于上游 [AFK-in-RL/yamabiko](https://github.com/AFK-in-RL/yamabiko) 313.90 的自维护版本，只保留 **Linux amd64 命令行客户端**，不包含桌面面板、移动端和其他系统实现。依赖 [github.com/syksu/tsubasa](https://github.com/syksu/tsubasa) `v1.1.0`。

当前版本：`1.1.0`（`-version` 可查看）。

## 构建

需要 Go 1.27.5 或更高版本：

```sh
# 单个程序
go build -o yamabiko ./cmd/yamabiko

# 静态二进制，输出到 dist/amd64/yamabiko
bash deploy/build-linux.sh

# 发布包：dist/yamabiko-VERSION-linux-amd64.tar.gz 和 SHA256SUMS-VERSION
bash deploy/build-release.sh 1.1.0
```

## 运行

TUN/VPN 模式需要 root（`CAP_NET_ADMIN`）和 `/dev/net/tun`；SOCKS/HTTP 代理模式不需要 root；TPROXY 模式需要 root、`CAP_NET_ADMIN`、`CAP_NET_BIND_SERVICE`、`iptables`（`xt_TPROXY`）和 `ip`（iproute2）。

```sh
# 先准备配置，参考 deploy/yamabiko.toml.example（简短）或
# yamabiko.example.toml（完整字段说明）
sudo ./yamabiko -config yamabiko.toml
```

- 服务端需要运行 `tsubasa-tun -streams` 才能使用流模式；否则客户端会回退到 packet mode。
- systemd 单元见 `deploy/systemd/yamabiko.service`。
- `control` 配置的控制接口在 adapter/proxy 模式可用（Unix socket 或本地 HTTP）；仓库不含桌面面板。
- 应用分流需要的 Linux 能力：TUN 需要 `CAP_NET_ADMIN`，`[apps]` 还需要 `CAP_SYS_PTRACE` 和 `CAP_DAC_READ_SEARCH`。
- 本版同步上游 313.90 的路由规则、nodes/mesh、自更新与安全修复；在 adapter/proxy 模式下可用。TPROXY 为本项目自建功能，上游官方版不包含。

## TPROXY 模式（Linux 客户端网关）

`mode = "tproxy"` 让 yamabiko 不创建 TUN，而用 Linux netfilter 的 TPROXY
target 接管来自局域网设备的 TCP/UDP。适合手机、电视等把默认网关和 DNS
都指向本机的设备。

```toml
mode = "tproxy"
server = "example.com:15300"
tun-addr = "10.9.0.2/24"     # 隧道内部地址；也用于没有流时的 originator 回退

[tproxy]
listen = "0.0.0.0:7891"      # 本机透明监听端口，仅 IPv4
lan = ["192.168.1.0/24"]     # 要接管的客户端网段；省略时使用本机所在私有网段
```

- 局域网设备的默认网关和 DNS 指向本机 IPv4 地址（手工设置或由路由器 DHCP 下发）。
- TCP 和 UDP 流量经 TPROXY 交给 yamabiko：有流时走 tsubasa streams，否则走现有
  originator 的 packet 回退。
- 所有来自 `lan` 的 53 端口流量改送到配置 `dns` 中的第一个解析器，经隧道解析。
- 需要 root / `CAP_NET_ADMIN` / `CAP_NET_BIND_SERVICE`（回包 socket 绑定原目标端口，
  可能是 DNS 53 等低端口）、`iptables`（内核提供 `xt_TPROXY`）和 `ip` 命令；
  `deploy/systemd/yamabiko.service` 已包含这些能力。
- 只接管 IPv4 TCP/UDP：不处理 ICMP 和 IPv6。本机自身发出的流量不经过
  TPROXY；`route.direct`、`route.rules`、names desk、`[apps]` 和 `[gateway]`
  不在此模式生效；nodes/mesh 也不支持。
- `control` 控制平面和配置热重载在此模式不可用；`metrics` 仍可用。
- 服务端保持现有配置即可（`tsubasa-tun -streams`；需要 packet 回退时加
  `-gateway`），服务端不需要支持 TPROXY。
- TPROXY 规则使用 `fwmark 0x233`、策略路由表 `233`，退出时自动清理。

## 文档

- [分流规则](docs/routing.md)
- [威胁模型](THREAT-MODEL.md)
- [更新日志](CHANGELOG.md)

## 许可

沿用上游的 [PolyForm Noncommercial License 1.0.0](LICENSE)，并保留 [NOTICE](NOTICE) 中的 `Required Notice:`。
