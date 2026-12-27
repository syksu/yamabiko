# yamabiko（Linux amd64 CLI 自用版）

基于上游 [AFK-in-RL/yamabiko](https://github.com/AFK-in-RL/yamabiko) 312.25 及后续修改的自维护版本，只保留 **Linux amd64 命令行客户端**，不包含桌面面板、移动端和其他系统实现。依赖 [github.com/syksu/tsubasa](https://github.com/syksu/tsubasa) `v1.0.0`。

当前版本：`1.0.0`（`-version` 可查看）。

## 构建

需要 Go 1.27.5 或更高版本：

```sh
# 单个程序
go build -o yamabiko ./cmd/yamabiko

# 静态二进制，输出到 dist/amd64/yamabiko
bash deploy/build-linux.sh

# 发布包：dist/yamabiko-VERSION-linux-amd64.tar.gz 和 SHA256SUMS-VERSION
bash deploy/build-release.sh 1.0.0
```

## 运行

TUN/VPN 模式需要 root（`CAP_NET_ADMIN`）和 `/dev/net/tun`；SOCKS/HTTP 代理模式不需要 root。

```sh
# 先准备配置，参考 deploy/yamabiko.toml.example（简短）或
# yamabiko.example.toml（完整字段说明）
sudo ./yamabiko -config yamabiko.toml
```

- 服务端需要运行 `tsubasa-tun -streams` 才能使用流模式；否则客户端会回退到 packet mode。
- systemd 单元见 `deploy/systemd/yamabiko.service`。
- `control` 配置的控制接口仍可用（Unix socket 或本地 HTTP）；仓库不含桌面面板。
- 应用分流需要的 Linux 能力：TUN 需要 `CAP_NET_ADMIN`，`[apps]` 还需要 `CAP_SYS_PTRACE` 和 `CAP_DAC_READ_SEARCH`。

## 文档

- [分流规则](docs/routing.md)
- [威胁模型](THREAT-MODEL.md)
- [更新日志](CHANGELOG.md)

## 许可

沿用上游的 [PolyForm Noncommercial License 1.0.0](LICENSE)，并保留 [NOTICE](NOTICE) 中的 `Required Notice:`。
