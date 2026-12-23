# 密码管理器配置指南

## 1Password

安装 [1Password CLI](https://developer.1password.com/docs/cli/get-started/)，在桌面应用「设置 → 开发者」中启用 [Integrate with 1Password CLI](https://developer.1password.com/docs/cli/app-integration/)。

将 `Work/VPN` 换成你的保险库和条目名。动态验证码保留 `?attribute=otp`。

```text
用户名  ["op","read","op://Work/VPN/username"]
密码    ["op","read","op://Work/VPN/password"]
验证码  ["op","read","op://Work/VPN/one-time password?attribute=otp"]
```

## Bitwarden

安装 [Bitwarden CLI](https://bitwarden.com/help/cli/)，首次运行 `bw login`。将 `Company VPN` 换成条目名或 ID。

```text
用户名  ["bw","get","username","Company VPN"]
密码    ["bw","get","password","Company VPN"]
验证码  ["bw","get","totp","Company VPN"]
```

先从托盘退出 UnEasyConnect，再从同一终端解锁并启动，让应用继承 `BW_SESSION`。请勿将会话密钥写入配置。

**macOS / Linux**（Linux 请替换程序路径）

```sh
BW_SESSION="$(bw unlock --raw)" &&
  BW_SESSION="$BW_SESSION" /Applications/UnEasyConnect.app/Contents/MacOS/UnEasyConnect
unset BW_SESSION
```

**Windows**（在程序目录打开 PowerShell）

```powershell
$env:BW_SESSION = bw unlock --raw
if ($LASTEXITCODE -eq 0 -and $env:BW_SESSION) {
  Start-Process .\UnEasyConnect.exe
}
Remove-Item Env:BW_SESSION -ErrorAction SilentlyContinue
```

## pass

配置 [pass](https://www.passwordstore.org/) 后，用户名和密码各存为单行条目。动态验证码需安装 [pass-otp](https://github.com/pass-extension/pass-otp)。

```text
用户名  ["pass","show","vpn/username"]
密码    ["pass","show","vpn/password"]
验证码  ["pass","otp","vpn/totp"]
```
