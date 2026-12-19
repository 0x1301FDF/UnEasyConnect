# 发布 UnEasyConnect

1. 将 `v1.2.3` 或 `v1.2.3-rc.1` 格式的标签推送到 GitHub。等待 [Release](https://github.com/NemoAlex/UnEasyConnect/actions/workflows/release.yml) 完成测试、跨平台构建和 Mac 公证。此时尚未创建公开发行版。
2. 在已登录 GitHub CLI 且有工作流运行权限的 Mac 上，使用最新 main 的签名脚本，在仓库根目录执行 Release 摘要里的 `python3 tools/windows_sign.py <运行编号>`。构建产物保留 3 天，过期后需重新运行构建。
3. 核对显示的标签和提交。输入 SimplySign 邮箱和手机当前的六位动态码。脚本从官方发布页获取固定版本的第三方工具 [ssign](https://github.com/le-syl21/ssign)，核对 SHA-256 后在本机调用 Certum 签署四个 EXE。一次性动态码仅传给本机签名进程，会话缓存保存在临时目录。无需上传二维码、长期密钥或动态码。
4. 脚本在本机 `dist` 中保存公开签名，随后向 main 上的 [Verify signatures and publish](https://github.com/NemoAlex/UnEasyConnect/actions/workflows/publish.yml) 提交构建编号及公开签名。Windows 运行器会从原始构建还原签名文件，验证 Authenticode 信任链、证书指纹和时间戳。验证通过后自动发布全部 12 个发布包和校验和。带预发布后缀的标签会创建预发行版。

## macOS 打包

macOS 桌面版按架构生成 DMG，命令行版保留 `.tar.gz`。发布时先公证应用和命令行程序，将公证票据附加到应用，再制作、签名和公证 DMG。校验镜像及内部应用后生成 SHA256SUMS。

本地预览需在 macOS 上使用 Python 3.11 或更高版本和项目所需的 Go 环境。在仓库根目录运行以下命令，Intel Mac 将 `darwin_arm64` 换成 `darwin_amd64`。

```sh
work=$(mktemp -d)
python3 -m venv "$work/env"
"$work/env/bin/python" -m pip install --only-binary=:all: --require-hashes -r tools/dmg-requirements.txt
"$work/env/bin/python" tools/release.py v1.2.3 --target darwin_arm64 --output "$work/dist"
```

## 证书维护

- Apple 凭据保存在 GitHub 的 `macos-release` 环境中，仅允许 `v*` 标签使用。更换 Apple 专用密码后，同时更新环境的 `APPLE_APP_PASSWORD` 和本机 `UnEasyConnect` 公证凭据。更换签名证书时更新 `APPLE_CERTIFICATE_P12`（包含私钥、证书和中间证书的加密 P12，Base64 编码）及 `APPLE_CERTIFICATE_PASSWORD`。
- Windows 使用 Royl Design & Technology Co., Ltd. 的 Certum 云证书。换证时同步更新 `windows_sign.py` 的序列号和 SHA-1 指纹，并在新标签中包含该提交。

如果提交后需要重试同一构建，在原来的 Mac 上运行 `python3 tools/windows_sign.py <运行编号> --retry` 可重用公开签名。
