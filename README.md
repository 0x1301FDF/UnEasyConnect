# UnEasyConnect

UnEasyConnect 是一款支持 EasyConnect、aTrust 和天融信 TopSAP 的 VPN 客户端，适用于 macOS、Linux 和 Windows。无需安装官方客户端。

从 [GitHub Releases](https://github.com/NemoAlex/UnEasyConnect/releases) 下载对应系统和处理器架构的发布包。两个版本任选其一。

| 版本 | 文件名开头 | 使用方式 |
|---|---|---|
| [桌面版](#桌面版) | `uneasyconnect-desktop_` | 在窗口中填写配置，通过菜单栏或系统托盘管理连接 |
| [命令行版](#命令行版) | `uneasyconnect-cli_`（旧版为 `uneasyconnect_`） | 编辑 YAML 配置文件，在终端中启动和断开连接 |

macOS 对应 `darwin`，Linux 对应 `linux`，Windows 对应 `windows`。Apple 芯片和其他 ARM64 设备选 `arm64`，Intel 或 AMD 的 x86-64 设备选 `amd64`。

两个版本都支持以下接入方式，也可以同时连接多个 VPN。

- **系统 TUN** 按路由规则将内网流量送入 VPN，应用无需设置代理。需要管理员权限，详见[平台要求](#平台要求)。
- **本地 SOCKS5** 在本机提供代理，无需管理员权限。可以在浏览器中单独设置，也可以作为 Surge、Clash 等客户端的上游代理。

## 桌面版

**macOS** 打开 `.dmg`，将 UnEasyConnect 拖到「应用程序」文件夹，再从该文件夹启动。Windows、Linux 和旧版 macOS 压缩包解压后即可运行。

打开 `UnEasyConnect`，点击「新建配置」，填写网关地址、用户名和密码，选择接入方式后保存。也可以直接导入已有的 YAML 配置。

在配置窗口点击「连接」。有系统托盘时，关闭配置窗口不会断开 VPN。可从 macOS 菜单栏或系统托盘连接、断开 VPN，选择「管理配置…」修改设置，或打开「会话日志…」查看和复制日志。

选择「系统 TUN」时，请按系统提示授权。多个 TUN 连接和自动重连共用临时辅助进程，最后一个 TUN 连接结束后它会自动退出，不安装后台服务。下次连接时系统可能再次要求授权。SOCKS5 模式无需授权。

## 命令行版

按网关类型下载模板，另存为 `vpn.local.yaml`，放在解压后的可执行文件旁。

| 网关 | 配置模板 |
|---|---|
| EasyConnect | [easyconnect.example.yaml](configs/easyconnect.example.yaml) |
| aTrust | [atrust.example.yaml](configs/atrust.example.yaml) |
| 天融信 TopSAP | [topsec.example.yaml](configs/topsec.example.yaml) |

编辑模板中的 `vpn.server`、`vpn.username` 和 `vpn.password`，保留其他字段。`server` 填写官方客户端的 HTTPS 入口地址，例如 `https://vpn.example.com:10443`。配置文件包含登录凭据，请妥善保管。

所有字段、默认值和配置示例请参阅[详细配置说明](CONFIGURATION.md)。

在解压目录打开终端，运行以下命令。模板默认使用 TUN 模式，macOS 和 Linux 需加 `sudo`，Windows 需以管理员身份打开 PowerShell。

| 系统 | 启动命令 |
|---|---|
| macOS / Linux | `sudo ./uneasyconnect -config ./vpn.local.yaml` |
| Windows | `.\uneasyconnect.exe -config .\vpn.local.yaml` |

按终端提示完成认证，按 `Ctrl+C` 断开连接。

### 同时连接多个 VPN

每个 VPN 使用一份配置文件，重复指定 `-config` 即可。可以混用不同协议和接入模式。

```sh
sudo ./uneasyconnect -config office.yaml -config lab.yaml
```

日志按文件名区分，验证码和新密码会依次提示输入。单条连接失败时，其他连接继续运行。按 `Ctrl+C` 断开全部连接。

## 两个版本的使用注意事项

### 平台要求

| 系统 | TUN 模式要求 |
|---|---|
| macOS | 桌面版通过系统授权框请求管理员权限 |
| Linux | 桌面版需要 `pkexec` 和桌面 polkit 认证代理。两个版本都需要 `ip` 命令。自动配置系统 DNS 或使用域名映射还需 systemd-resolved 和 `resolvectl` |
| Windows 10 及以上 | 桌面版通过 UAC 授权。请将与系统架构匹配的官方签名版 `wintun.dll` 放在程序旁。域名映射需要本地 NRPT 规则生效 |

Windows 强制终止程序可能遗留带 `UnEasyConnect-` 标记的 NRPT 规则，建议先断开连接再退出。下次建立带域名映射的 TUN 连接时，会清理已退出进程遗留的 `UnEasyConnect-Hosts-` 映射规则。

### 多个 VPN 的路由和端口

- 多条 TUN 连接的虚拟 IP 不能相同，路由网段不能重叠。发生冲突时，已连接的 VPN 继续运行。可手动缩小路由范围，或为访问相同内网 IP 的应用分别指定不同的 SOCKS5 代理。
- 最多一条 TUN 连接可以使用不限定域名的 DNS。其他连接请设置不同的分域后缀或禁用 DNS。
- 每条 SOCKS5 连接使用不同的本地端口。填入 `127.0.0.1:0` 可自动分配端口，实际地址见桌面窗口或命令行日志。

### 认证与重连

- **EasyConnect** 支持密码、图形验证码、短信码、TOTP 和客户端证书，暂不支持 SSO。桌面版会弹窗提示输入验证码。
- **aTrust** 目前仅支持密码认证。网关有多个认证域时，请填写对应的认证域。
- **天融信 TopSAP（实验支持）** 支持密码和人工图形验证码，暂不支持短信、TOTP 或客户端证书。首次连接会在配置旁生成 `.topsec-device-id`，请确保目录可写，迁移配置时一并复制该文件。

**EasyConnect 设备验证**　网关要求硬件特征码认证（HID）时，两个版本默认都会自动采集本机硬件信息，并向网关提交设备标识、MAC 地址和主机名。网关要求登记设备时，桌面版和命令行版都会自动提交申请，无需确认。断线自动重连时不会提交登记申请。若需审批，请在管理员批准后重新连接。详见 [HID 配置说明](CONFIGURATION.md#easyconnect)。

**登录时修改密码**　如果 EasyConnect 或 TopSAP 网关要求改密，请按提示输入并确认新密码。修改成功后，客户端会用新密码重新登录。

- **桌面版**会在网关确认改密成功后更新本地配置。若配置由 YAML 导入，原文件保持不变。
- **命令行版**不会显示输入的密码，留空可取消。修改成功后，请手动更新配置文件中的 `vpn.password`。

EasyConnect 默认自动重连。需要人工验证或改密时，自动重连会停止，请手动重新连接。aTrust 和 TopSAP 断线后需手动重新连接。

目前仅支持 IPv4。**断线期间不会自动阻断流量**，TUN 断开后系统会恢复原有路由和 DNS。VPN 恢复后，应用可能需要重新建立连接。

## 许可与致谢

项目采用 [AGPL v3](LICENSE)。协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。
