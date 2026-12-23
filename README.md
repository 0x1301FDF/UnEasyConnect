# UnEasyConnect

UnEasyConnect 支持 EasyConnect、aTrust 和天融信 TopSAP（实验性），可在 macOS、Linux 和 Windows 10 及以上系统运行，无需安装官方客户端。

桌面版和命令行版均支持同时连接多个 VPN。系统 TUN 需要管理员权限，本地 SOCKS5 无需提权。

[下载与使用说明](https://nemoalex.github.io/UnEasyConnect/) · [配置参考](CONFIGURATION.md)

## 报告连接问题

两端默认记录 DEBUG 日志，无需开启。请一并说明出错时间和操作步骤。

- 桌面版在对应连接的「日志」窗口点击「复制报障日志」。可在「DEBUG」页预览最近 500 条，退出程序后记录会清空。
- 命令行版默认将 DEBUG 输出到标准错误。报障时在原命令后加 `-debug-log report.log`，复现问题后只分享这个新文件。已有同名文件不会被覆盖。

报障记录包含系统和构建信息、连接阶段、接口名、状态码和耗时。请勿提交完整终端输出、配置文件或登录截图。

## 桌面版

点击菜单栏或系统托盘图标打开「连接概览」，可管理多个连接、查看系统路由或复制 SOCKS5 地址。左侧可新建配置或导入 YAML。填写网关地址后，可在保存前点击「检测网关」查看登录方式和兼容性，无需填写 VPN 账号密码。

桌面版启动时及之后每 12 小时会向 GitHub 检查最新稳定版，也可右键点击菜单栏或系统托盘图标，选择「检查更新」。有新版时，主窗口左下角的退出按钮左侧会出现下载图标。点击图标，再选择「下载并安装」即可校验并安装对应系统和架构的更新。当前连接会保持，退出并重新打开应用后生效。若安装目录不可写，可点击「发布页」手动更新。

## 命令行版

选择 [EasyConnect](configs/easyconnect.example.yaml)、[aTrust](configs/atrust.example.yaml) 或 [天融信 TopSAP](configs/topsec.example.yaml) 配置模板，保存为 `vpn.local.yaml`，填写 `vpn.server`（完整 HTTPS 地址）、`vpn.username` 和 `vpn.password`。aTrust 也可使用[手机号短信、CAS 或自定义 HTTPS OAuth2](CONFIGURATION.md#atrust)，无需填写 VPN 密码。

运行 `./uneasyconnect debug probe -summary -config ./vpn.local.yaml` 可[检测网关](CONFIGURATION.md#检测网关)。aTrust 会列出登录方式和认证域，并标注客户端尚未接入的方式。

模板默认使用 TUN 模式。连接多个 VPN 时可重复指定 `-config`。

| 系统 | 启动命令 |
|---|---|
| macOS / Linux | `sudo ./uneasyconnect -config ./vpn.local.yaml` |
| Windows（管理员 PowerShell） | `.\uneasyconnect.exe -config .\vpn.local.yaml` |

## 各协议支持情况

下表适用于 UnEasyConnect 桌面版和命令行版。网关功能随产品版本和账号策略而异。若登录时需要多项验证，每一步都要有客户端支持。

- **支持**表示 UnEasyConnect 已接入，附注列出使用条件。
- **未接入**表示已有官方文档、实际部署或协议实现证明网关提供该功能，但 UnEasyConnect 尚未实现。
- **协议未确认**表示 UnEasyConnect 尚未实现，现有资料也不足以判断协议是否提供。本次核查未发现可明确判定为“协议不提供”的项目。

### 登录与验证

| 网关要求 | EasyConnect | aTrust | 天融信 TopSAP（实验性） |
|---|---|---|---|
| 账号密码 | 支持 | 支持，自动获取[密码认证域](CONFIGURATION.md#atrust)，多个时可选择 | 支持 NG 网关，需开启密码登录、关闭客户端检查 |
| 输入图片中的字符 | 支持 | [未接入](https://bbs.sangfor.com.cn/atrustdeveloper/appsdk/android/android_sdk_username_password_randcode_auth.html) | 支持按需或始终显示验证码 |
| 按顺序点选图片 | 协议未确认 | 支持，桌面版直接点选，命令行版输入坐标 | 协议未确认 |
| 手机号短信直接登录 | 协议未确认 | 支持，需网关提供短信登录入口 | 协议未确认 |
| 短信二次验证 | 支持 | 支持普通短信和自定义短信 | [未接入](https://xjzx.tjutcm.edu.cn/info/1037/1629.htm) |
| 已绑定的 TOTP 动态口令 | 支持手动输入或自动生成 | 支持手动输入或自动生成 | 协议未确认，见下方说明 |
| 首次绑定 TOTP | [未接入](https://nic.imust.edu.cn/info/1021/1667.htm)，请在官方入口绑定 | 支持[扫码绑定](CONFIGURATION.md#atrust)，网关允许时可重新绑定 | 协议未确认 |
| 密码登录后追加客户端证书验证 | 支持 PEM 证书和私钥 | 实验性支持 PEM 证书和私钥 | 协议未确认（指先密码后证书） |
| 网关要求修改密码 | 支持，改密后重新登录 | 支持密码登录时按提示改密 | 支持，改密后重新登录 |
| CAS 票据登录 | 协议未确认 | 实验性支持 `auth/cas`，需手动回调 | 协议未确认 |
| 自定义 HTTPS OAuth2 登录 | 协议未确认 | 实验性支持 `auth/httpsOauth2`，需手动回调 | 协议未确认 |
| 其他 OAuth2、钉钉、浙政钉、企业微信、飞书 | 协议未确认 | 实验性支持带匹配回调的浏览器入口 | 协议未确认 |
| 证书或 U-Key 直接登录 | 协议未确认 | 实验性支持 PEM 文件证书，暂不支持 U-Key | 协议未确认 |
| 手机扫码登录 | 协议未确认 | 实验性支持 `auth/qrcode` | 协议未确认 |
| 设备扫码验证、策略告警确认 | 协议未确认 | 支持六位设备码、纯文本告警 | 协议未确认 |
| 自定义令牌二次验证 | 协议未确认 | 支持手动输入令牌码 | 协议未确认 |
| 单独输入 RADIUS 二次口令 | 协议未确认 | 支持 | 协议未确认 |
| 设备标识与登记 | 支持自动采集或手动填写 HID，可验证和登记 | 支持复用或指定设备 ID，可信设备超限时可选择旧设备解绑 | 支持自动生成并复用设备 ID，也可手动指定 |

- **aTrust 网页应用**可在桌面版连接详情中打开。只需要网页应用时可选择「本机接入 → 网页应用」。浏览器可能需要单独登录。
- **aTrust 一键登录与浏览器交接**为实验功能，依赖同一台电脑上已登录同一网关的官方客户端。详见[使用条件](CONFIGURATION.md#atrust)。
- **aTrust 浏览器登录**仅适用于网关提供匹配登录入口、浏览器能返回未使用的完整回调地址的环境。先检测网关，选择对应方式和认证域，再按提示完成[手动回调](CONFIGURATION.md#atrust)。已通过模拟网关测试，尚未在真实身份提供方完成联调。
- **aTrust 手机号登录**时，桌面版选择「手机号短信」，命令行版设置 `vpn.atrust.login_method: sms`，用 `vpn.username` 填写手机号。每次连接需手动输入短信验证码，断线后请手动连接。
- EasyConnect 和 aTrust 收到可识别的单个短信接收号码时，只显示尾号。EasyConnect 会分别提示短信、动态口令或客户端证书验证失败。
- 三个协议均可手动刷新图片验证码。桌面版点击「换一张」，命令行版在输入验证码或坐标时输入 `/refresh`。
- **aTrust** 默认按配置保存设备 ID。可信设备名额已满时，请核对设备信息后再确认解绑。取消会停止本次登录。详见[认证域与设备设置](CONFIGURATION.md#atrust)。
- 天融信部分 [VPN 门户](https://vpn.zjxu.edu.cn/) 提供 Google 身份验证器绑定。尚未确认 TopSAP NG 客户端登录是否使用同一套 TOTP 流程。
- EasyConnect 和 aTrust 已绑定 **TOTP** 的账号可留空 `vpn.totp_secret`，登录时输入当前口令。要自动生成，可填写绑定时获得的 Base32 密钥或[标准 TOTP 链接](CONFIGURATION.md#导入-totp-链接)。
- 命令行版需要**交互式终端**才能输入验证码或修改密码。网关确认改密成功后，桌面版和命令行版都会自动更新当前配置的 `vpn.password`。若保存失败，客户端会提示手动更新，并继续用新密码登录。
- UnEasyConnect 目前无法仅凭证书登录、扫码登录或在客户端内重新绑定令牌。

### 网关与隧道兼容性

| 场景 | EasyConnect | aTrust | 天融信 TopSAP（实验性） |
|---|---|---|---|
| 自动获取 IPv4 路由 | 支持 | 支持 | 客户端仅解析 ACL 分流，最多 500 条规则，全隧道未接入 |
| 使用网关下发的 DNS 服务器 | 支持 | 支持 | 支持，SOCKS5 和手动路由的 TUN 可单独获取 DNS，示例配置默认关闭 |
| 使用网关下发的静态域名映射 | 支持 | 支持精确域名和 IPv4 地址 | 协议未确认 |
| 国密 TLCP 连接 | 协议未确认 | 协议未确认 | 支持，按网关配置选择 TLS 或 TLCP |
| 在线保活 | 支持 | 支持，定期刷新会话 | 支持，发送心跳包 |

**TopSAP** 按网关策略显示图形验证码。手动填写的设备 ID 须为 32 位十六进制字符串。数据隧道要求 NG（`ngvone`）、SM4 加密且关闭压缩。登录策略或数据隧道不兼容时，客户端会提示具体原因。

### UnEasyConnect 客户端功能

以下功能由客户端实现，表中的可用性仅指当前版本的 UnEasyConnect。

| 功能 | EasyConnect | aTrust | 天融信 TopSAP（实验性） |
|---|---|---|---|
| 系统 TUN / 本地 SOCKS5 | 均支持 | 均支持 | 均支持 |
| 断线后自动重新登录并恢复连接 | 默认开启 | 密码登录默认开启，其他方式需手动重连 | 默认开启 |

- 使用账号密码登录时，两端的 TUN 和 SOCKS5 模式均默认自动重连。可在桌面版关闭「断线后自动重连」，或将 [`connection.reconnect`](CONFIGURATION.md#出站方式和重连) 设为 `false`。
- 重连时，EasyConnect 可验证已登记的设备，aTrust 会沿用本次选择的认证域。若网关要求手动输入验证码、处理设备绑定或修改密码，请手动重新连接。
- 三个协议均支持直连、通过 SOCKS5 或 SSH 访问网关，以及手动设置路由、DNS 和[静态域名映射](CONFIGURATION.md#静态域名映射)。
- 桌面版保存配置及两端连接前会检查启用的证书文件、有效期和客户端证书与私钥的匹配情况。
- 验证**网关证书**时，三个协议均支持自定义 CA 和 [SHA-256 指纹白名单](CONFIGURATION.md#网关证书)。启用白名单后仅核对指纹，添加前请向管理员确认。TopSAP 国密连接需同时核对签名和加密证书。

## 注意事项

- **Linux TUN** 需要 `ip`，桌面版还需要 `pkexec` 和 polkit 认证代理。自动配置系统 DNS 或使用域名映射需要 systemd-resolved 和 `resolvectl`。
- **网络限制** 仅支持 IPv4。VPN 断线期间不会自动阻断流量。

## 许可与致谢

项目采用 [AGPL v3](LICENSE)。协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。
