# UnEasyConnect

UnEasyConnect 是用 Go 实现的命令行 VPN 客户端，支持 EasyConnect、aTrust 和天融信 TopSAP 网关。

macOS、Linux 和 Windows 用户也可以使用桌面图形界面创建、编辑配置并管理连接。

## 项目特点

### TUN 或 SOCKS，按需选择接入方式

**TUN 模式**通过系统虚拟网卡承接流量，应用无需设置代理。路由规则既可以使用 VPN 服务端下发的配置，也可以自定义，按需选择进入 VPN 的内网网段。

**SOCKS 模式**提供本地 SOCKS5 代理，既可直接作为浏览器代理，也可作为 Surge、Clash 等客户端的上游，由这些客户端统一管理分流规则。

### 通过 SSH 隧道或 SOCKS5 代理访问 VPN 服务器

填写本机 SSH 别名即可通过系统 OpenSSH 连接网关，支持 SSH Config 中的多级跳转。客户端自动分配本地端口，断开时关闭隧道。

客户端支持通过 SOCKS5 代理连接 VPN 服务器，适用于本机没有内网环境、但需要连接内网 VPN 的场景。只要代理所在环境能够访问 VPN 服务器，即可借助该代理建立 VPN 连接；TUN 和 SOCKS 模式均可使用这条出站链路。

### 纯绿色软件

无需安装官方客户端，也无需运行安装程序或注册常驻服务。准备好可执行文件和配置文件即可启动，便于复制、迁移和在不同环境中使用。TUN 模式使用系统网络能力，各平台的权限和依赖要求见下文[平台要求与使用边界](#平台要求与使用边界)。

## 快速开始

### 1. 获取程序

从 [GitHub Releases](https://github.com/NemoAlex/UnEasyConnect/releases) 下载对应系统和架构的发布包并解压。发布包中的程序位于根目录，下文命令中的 `./bin/uneasyconnect` 相应替换为 `./uneasyconnect`。

也可以从源码构建。安装 Go 1.25 或更高版本，在项目目录运行：

```sh
go build -o bin/uneasyconnect ./cmd/uneasyconnect
```

### 2. 选择配置模板

按官方客户端类型下载对应模板，另存为本地配置文件：

| 客户端 | 配置模板 |
|---|---|
| EasyConnect | [easyconnect.example.yaml](configs/easyconnect.example.yaml) |
| aTrust | [atrust.example.yaml](configs/atrust.example.yaml) |
| 天融信 TopSAP | [topsec.example.yaml](configs/topsec.example.yaml) |

例如使用 EasyConnect 时，将下载的 `easyconnect.example.yaml` 另存为 `vpn.local.yaml`。

编辑 `vpn.local.yaml`，填写 `vpn.server`、`vpn.username` 和 `vpn.password`。`server` 使用官方客户端的 HTTPS 入口地址，包含实际端口。

三个模板均默认直连网关（`connection.use_proxy: false`）：

```yaml
connection:
  use_proxy: false
  proxy_url: ""
```

### 3. 启动连接

模板默认使用 TUN 模式。在 macOS / Linux 上运行：

```sh
sudo ./bin/uneasyconnect -config ./vpn.local.yaml
```

连接就绪后，应用可直接访问授权内网地址。按 `Ctrl+C` 断开并清理本次连接的网络配置。


## 同时连接多个 VPN

一个进程可同时运行多份配置，支持混用不同协议、TUN 和 SOCKS5。每份配置仍然只描述一个 VPN。桌面端可以逐个连接，命令行重复指定 `-config` 即可。

```sh
sudo ./bin/uneasyconnect -config office.yaml -config lab.yaml
```

各连接独立认证、保活和重连。命令行按文件名标注日志，需要输入验证码或新密码时依次提示。单条连接失败会立即报告，其他连接继续运行。按 `Ctrl+C` 断开全部连接。诊断命令 `debug` 每次只接受一份配置。

- **TUN** 每条连接使用独立网卡。虚拟 IP 或有效路由冲突时，先取得资源的连接继续运行，另一条会报告冲突。相同网段和相互包含的网段都算冲突，命令行参数顺序不决定优先级。可用 `network.tun_routes` 手动缩小范围。重连等待期间仍保留进程内的资源归属，系统网卡会重新创建。
- **DNS** 最多一条 TUN 连接可以使用不限定域名的 DNS。其他连接请设置不同的 `network.dns.domains` 或关闭 DNS。DNS 服务器的 IPv4 地址也会参与路由检查。macOS 还会检查静态域名映射冲突。
- **SOCKS5** 各连接使用不同的本地端口。填写 `network.socks_listen: "127.0.0.1:0"` 可自动分配，实际地址见连接日志或桌面端。重连时会尝试复用原端口。需要同时访问两个内网中的相同 IP 时，可给应用选择不同的 SOCKS5 代理。
- **出站链路** 如果新连接的网关、代理或 SSH 第一跳落入已有 VPN 路由，请先调整分流规则。使用自定义 SSH ProxyCommand 时请手动将实际出口 IP 加入 `network.tun_routes.exclude`。

## 常用配置

配置分为三个部分：`vpn` 设置网关和认证，`connection` 设置到网关的连接方式，`network` 设置本机如何访问内网。以下片段用于修改已有配置中的对应部分。

### 通过 SSH 隧道连接网关

在桌面端「出站方式」选择「SSH 隧道」，或在 YAML 现有的 `connection` 下配置以下字段。保留原来的 VPN 网关地址，移除已有的 `use_proxy` 和 `proxy_url`，或将它们设为 `false` 和空字符串。

```yaml
connection:
  transport: ssh
  ssh:
    host: vpn-exit
    # config_file: ~/.ssh/config  # 可选，相对路径以 VPN 配置文件所在目录为准
    # executable: ssh             # 可选，可指定 OpenSSH 客户端的绝对路径
```

例如，在本机 SSH Config 中配置跳板机和能够访问 VPN 网关的出口主机。

```sshconfig
Host jump
    HostName jump.example.com
    User alice

Host vpn-exit
    HostName 10.0.0.8
    User alice
    ProxyJump jump
```

- 先在终端用 `ssh vpn-exit` 核实各级主机公钥，配置密钥或 SSH Agent，确保所有跳转均可免交互登录并允许 TCP 转发。客户端不会提示输入 SSH 密码。使用 sudo 时，SSH 以调用 sudo 的用户身份运行，Agent 需要可用的 `SSH_AUTH_SOCK`。
- 仅 SSH 模式需要系统 OpenSSH。Windows 如缺少 `ssh.exe`，在「设置 → 可选功能」中安装「OpenSSH 客户端」。连接失败不会回退直连。
- 客户端通过回环地址上的临时 SOCKS5 端口连接网关。系统 OpenSSH 处理别名、Include、ProxyJump 和 ProxyCommand。请只使用可信的配置文件和可执行文件，SSH 配置可以执行本机命令。
- TUN 模式会排除 SSH 第一跳解析出的 IPv4 地址。自定义 ProxyCommand 的实际出口无法自动判断，请按需将其 IPv4 地址加入 `network.tun_routes.exclude`。
- 本地端口被占用时自动换端口，含首次在内最多尝试 3 次，共用 `connection.timeout` 指定的启动时间。客户端确认 OpenSSH 已接受该端口的连接且 SOCKS5 握手成功后，才会连接 VPN 网关。VPN 会话结束时关闭隧道。EasyConnect 启用自动重连时会同时重建 SSH 隧道。

### 通过 SOCKS5 代理连接网关

如果访问网关需要已有代理（例如 SSH 动态代理），设置：

```yaml
connection:
  use_proxy: true
  proxy_url: "socks5h://127.0.0.1:1080"
```

`socks5://` 和 `socks5h://` 均由代理解析网关域名。代理不可用时连接失败，不回退直连。

程序不读取 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY`（及其小写形式）；到网关的出站连接由 `connection.transport`（`direct`、`socks5`、`ssh`）及对应配置控制，未指定时沿用 `use_proxy` 和 `proxy_url`。

网关和代理端点会自动排除在 VPN 路由之外。如果 SSH 服务器也位于 VPN 路由范围内，将它的 IPv4 地址加入 `network.tun_routes.exclude`。

### 让应用使用本地 SOCKS5

修改 `network` 中的这两个字段，其余配置保留：

```yaml
network:
  mode: socks
  socks_listen: "127.0.0.1:1081"
```

无需 `sudo`：

```sh
./bin/uneasyconnect -config ./vpn.local.yaml
```

在应用中设置 SOCKS5 地址 `127.0.0.1:1081`，并启用通过代理解析域名。例如：

```sh
curl --proxy socks5h://127.0.0.1:1081 https://internal.example
```

本地监听端口应与出站代理端口不同。`network.socks_listen` 是供应用使用的代理，`connection.proxy_url` 是程序连接 VPN 网关时使用的代理。

### 路由与 DNS

TUN 默认使用网关下发的路由；也可手动指定内网 IPv4 网段：

```yaml
network:
  mode: tun
  tun_routes:
    mode: manual
    include: ["10.20.0.0/16"]
    exclude: []
  dns:
    mode: manual
    servers: ["10.20.0.53"]
    domains: ["internal.example"]
```

- `tun_routes.mode`：可选，默认 `auto`；`manual` 时填写 `include`。仅支持 IPv4 分流路由，不接受默认路由，不替换已有路由。
- `dns.mode`：可选，默认 `disabled`。`auto` 使用网关下发的 DNS，`manual` 使用 `servers`；网关没有下发 DNS 时，`auto` 不配置 DNS。
- `dns.domains`：可选，指定分域后缀；留空表示不限定域名。DNS 为 `disabled` 时，`servers` 和 `domains` 须为空或省略。

TUN 模式配置系统 DNS；SOCKS 模式在 VPN 用户态网络栈内解析域名。手动配置路由不会扩大网关授予的访问权限。

### 静态内网域名映射

macOS TUN、SOCKS 模式和 `debug check` 自动使用 EasyConnect 服务端资源中的域名 → IPv4 映射，即使服务端未下发 DNS 地址也可解析这些域名。还可手工补充或覆盖映射：

```yaml
network:
  mode: socks
  socks_listen: "127.0.0.1:1081"
  hosts:
    app.internal.example: "10.20.0.8"
```

解析顺序为手工 `hosts` → 服务端映射 → 已配置的 DNS。映射不依赖 `dns.mode`，`disabled` 时仍可使用；未命中映射且没有可用 DNS 时仍会失败，不回退到公网 DNS。服务端同一域名有多个 IPv4 时轮流选取，手工配置覆盖该域名的整个地址列表。

域名按大小写不敏感处理，可带末尾的点；仅支持精确名称，不支持通配符。手工值须为单个单播 IPv4，不接受回环、链路本地、组播或未指定地址。映射仅提供解析结果，仍受网关资源的协议、端口和地址授权限制，不会添加任意目标的访问权限。

macOS TUN 模式会在回环地址启动本地 DNS（随机端口，同时支持 UDP / TCP），为映射域名单独注册临时分域解析器，不修改系统 hosts 或覆盖原有 VPN DNS。将上例 `mode` 改为 `tun` 即可；映射目标必须在本次 VPN 路由内，不能命中排除地址、旁路网段或 VPN 自身地址，否则启动失败。需要时在 `tun_routes.include` 中明确配置已授权的目标网段。

映射仅精确匹配域名；AAAA 查询返回空答案。macOS 分域规则也会接收该名称的子域查询，未精确命中的子域仅转发给已配置且位于 VPN 路由内的 DNS；没有此类 DNS 时返回失败，不使用公网回退。映射答案 TTL 为 1 秒，以减少断开后的缓存残留。正常退出或初始化失败会清理本地监听和临时 DNS；DNS 项随持有它的 scutil 会话结束自动移除。

Linux / Windows TUN 尚未支持映射，配置 `network.hosts` 后会明确报错；这两个平台仍可使用 SOCKS / `debug check`。macOS 系统解析及正常清理、Ctrl+C、强制终止后的清理已通过管理员实机验证；真实 VPN / 浏览器访问和多会话场景仍待验收。

### 证书与超时

`connection.timeout` 可选，默认 `15s`，用于连接和请求超时。默认验证网关证书；私有 CA 可通过 `connection.tls.ca` 指定 PEM 文件。证书相对路径以配置文件所在目录为基准。

EasyConnect 会自动复用本次客户端已验证的 HTTPS 证书链中的中间证书，为缺少中间证书的 L3IP 隧道补链，无需额外配置。隧道仍验证可信根、域名、有效期及服务器证书用途；不会把下载的证书自动加入受信任根，也不会在验证失败后自动关闭校验。HTTPS 本身必须先通过验证。

## 认证说明

**EasyConnect**：支持密码认证及按网关要求输入验证码、短信码和 TOTP。可选 `vpn.easyconnect.totp_secret` 用于生成 TOTP；客户端证书使用成对的 `client_certificate.cert` 和 `key`。新增认证方式尚未经真实网关验收，SSO 尚不支持。

**aTrust**：当前仅支持密码认证，尚未完成真实网关验收。`vpn.atrust.auth_domain` 可省略；存在多个认证域时，通过 `./uneasyconnect debug probe -config vpn.local.yaml` 查看并填写 `loginDomain`。

**TopSAP（实验支持）**：支持 NG、TLS 或 TLCP 数据通道、SM4、IPv4、无压缩及 IPv4 分流 ACL。支持密码和人工图形验证码，不支持短信、TOTP 或客户端证书。首次连接会在配置旁保存 `.topsec-device-id` 身份文件，后续复用；目录需可写，移动配置时一并移动该文件。也可通过 `vpn.topsec.device_id` 指定已有的 32 位十六进制标识；部分网关可能不接受新标识。

EasyConnect 或 TopSAP 要求修改密码时，按终端提示输入并确认新密码；输入不回显，首次输入留空可取消。成功后程序使用新密码重新登录，**需手动更新配置中的 `vpn.password`**。若提示改密结果不明确，先确认密码是否已生效再重试。TopSAP 改密目前仅通过模拟网关测试。

## 平台要求与使用边界

| 平台 | TUN 要求与状态 |
|---|---|
| macOS | 管理员权限；已验证 EasyConnect TUN |
| Linux | root 和 `ip`；自动系统 DNS 还需 `resolvectl`；已在 Docker 验证 TopSAP TUN |
| Windows | 管理员权限和 Wintun DLL；尚未实机验收 |

Linux 没有 `resolvectl` 时可禁用自动 DNS 并自行配置。Windows 正常退出会清理本次创建的 DNS 规则，强制终止可能遗留带 `UnEasyConnect-` 标记的 NRPT 规则，需要手动清理。

EasyConnect 的 TUN / SOCKS 模式默认自动重连，可通过 `connection.reconnect: false` 关闭；`debug` 诊断命令仍只执行一次。通道恢复失败、Code 8 或会话保活被拒绝后，先清理旧会话，再重新认证、获取资源和虚拟 IP，并重新建立隧道、路由、DNS 与 SOCKS 服务。网络暂时不可用时持续重试，等待从 1 秒逐步增加到最多 30 秒，稳定运行一分钟后重置；Ctrl+C 可取消等待和认证。

错误凭据、证书验证失败、本地网络配置或清理失败会停止重连。需要人工输入验证码、短信码或 TOTP 时退出并提示交互登录；自动恢复不会主动发送短信，已配置的 TOTP 密钥和客户端证书可继续使用。首次登录成功改密后，新密码在本进程内用于重连，配置文件仍需手动更新。aTrust / TopSAP 尚未接入完整会话自动重登。

重建会话会断开原应用连接，SOCKS 端口在恢复期间暂停监听；应用需重新连接。TUN 清理期间系统会恢复原有路由和 DNS，**不提供断线流量阻断（kill switch）**。目前仅支持 IPv4。长时间运行、不同网关版本及部分认证方式仍需验证。

## 许可与致谢

协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。

项目采用 [AGPL v3](LICENSE)。
