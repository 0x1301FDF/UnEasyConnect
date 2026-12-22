# UnEasyConnect

UnEasyConnect 支持 EasyConnect、aTrust 和天融信 TopSAP（实验性），可在 macOS、Linux 和 Windows 10 及以上系统运行，无需安装官方客户端。

桌面版和命令行版均支持同时连接多个 VPN。系统 TUN 需要管理员权限，本地 SOCKS5 无需提权。

[下载与使用说明](https://nemoalex.github.io/UnEasyConnect/) · [配置参考](CONFIGURATION.md)

## 桌面版

点击菜单栏或系统托盘图标打开「连接概览」，可管理多个连接、查看系统路由或复制 SOCKS5 地址。左侧可新建配置或导入 YAML。

## 命令行版

选择 [EasyConnect](configs/easyconnect.example.yaml)、[aTrust](configs/atrust.example.yaml) 或 [天融信 TopSAP](configs/topsec.example.yaml) 配置模板，保存为 `vpn.local.yaml`，填写 `vpn.server`（完整 HTTPS 地址）、`vpn.username` 和 `vpn.password`。

模板默认使用 TUN 模式。连接多个 VPN 时可重复指定 `-config`。

| 系统 | 启动命令 |
|---|---|
| macOS / Linux | `sudo ./uneasyconnect -config ./vpn.local.yaml` |
| Windows（管理员 PowerShell） | `.\uneasyconnect.exe -config .\vpn.local.yaml` |

## 注意事项

- **Linux TUN** 需要 `ip`，桌面版还需要 `pkexec` 和 polkit 认证代理。自动配置系统 DNS 或使用域名映射需要 systemd-resolved 和 `resolvectl`。
- **Windows TUN** 首次使用时自动释放内置的 [Wintun](internal/systemtun/wintun/LICENSE.txt)，无需单独下载。
- **网络限制** 仅支持 IPv4。VPN 断线期间不会自动阻断流量。

## 许可与致谢

项目采用 [AGPL v3](LICENSE)。协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。
