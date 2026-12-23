package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
	"uneasyconnect/internal/easyconnect"
)

// Strip terminal control characters from gateway-controlled policy text.
func policyText(s string) string {
	s = strings.ReplaceAll(s, `\n`, "\n")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}

// PasswordUI is called on the connection goroutine. A desktop submission
// explicitly requests saving this profile once the gateway confirms the change.
type PasswordUI interface {
	PromptPassword(context.Context, string, PasswordRequest) (string, error)
	PasswordSaved(string, ProfileFile, error)
}

type PasswordRequest struct {
	Username  string
	Message   string
	MinLength int
	old       string
}

func (r PasswordRequest) Validate(next, confirm string) error {
	switch {
	case next == "":
		return errors.New("请输入新密码")
	case strings.ContainsAny(next, "\x00\r\n"):
		return errors.New("密码不能包含换行或空字符")
	case next == r.old:
		return errors.New("新密码不能与原密码相同")
	case utf8.RuneCountInString(next) < r.MinLength:
		return fmt.Errorf("新密码至少需要 %d 个字符", r.MinLength)
	case next != confirm:
		return errors.New("两次输入的密码不一致")
	}
	return nil
}

func (cfg *Config) requestPassword(ctx context.Context, policy easyconnect.PasswordPolicy, old string) (string, error) {
	if cfg.passwordUI == nil {
		return promptTerminalPassword(ctx, policy, old)
	}
	req := PasswordRequest{Username: cfg.Username, Message: policyText(policy.Message), MinLength: policy.MinLength, old: old}
	next, err := cfg.passwordUI.PromptPassword(ctx, cfg.profilePath, req)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return next, req.Validate(next, next)
}

var ErrExternalPassword = errors.New("密码已修改，请在外部来源中更新密码。配置引用保持不变。")

func (cfg *Config) passwordChanged(next string) {
	cfg.Password = next
	if cfg.sources["vpn.password"].present() {
		cfg.externalPassword = true
		if cfg.passwordUI != nil {
			cfg.passwordUI.PasswordSaved(cfg.profilePath, ProfileFile{}, ErrExternalPassword)
		} else {
			fmt.Fprintln(os.Stderr, ErrExternalPassword)
		}
		return
	}
	file, err := cfg.updateProfileField([]string{"vpn", "password"}, func(string) string {
		return next
	}, func(saved Config) error {
		if saved.Password != next {
			return errors.New("新密码无法原样保存")
		}
		return nil
	})
	if cfg.passwordUI != nil {
		cfg.passwordUI.PasswordSaved(cfg.profilePath, file, err)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "网关密码已修改，但未能保存到 %q。请手动更新 vpn.password。正在使用新密码重新登录。\n", cfg.profilePath)
		return
	}
	fmt.Fprintf(os.Stderr, "密码已修改并保存到 %q，正在重新登录。\n", cfg.profilePath)
}

func promptNewPassword(policy easyconnect.PasswordPolicy, old string, read func(string) (string, error), out io.Writer) (string, error) {
	req := PasswordRequest{MinLength: policy.MinLength, old: old}
	fmt.Fprintln(out, "网关要求修改密码。输入内容不会显示，留空可取消。")
	if policy.MinLength > 0 {
		fmt.Fprintf(out, "新密码至少需要 %d 个字符。\n", policy.MinLength)
	}
	if policy.Message != "" {
		fmt.Fprintln(out, policyText(policy.Message))
	}
	for {
		password, err := read("新密码：")
		if err != nil {
			return "", err
		}
		if password == "" {
			return "", errors.New("已取消修改密码")
		}
		if err := req.Validate(password, password); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		confirm, err := read("确认新密码：")
		if err != nil {
			return "", err
		}
		if confirm == "" {
			return "", errors.New("已取消修改密码")
		}
		if err := req.Validate(password, confirm); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		return password, nil
	}
}

func loginInteractivePassword(ctx context.Context, c *easyconnect.Client, cfg *Config) (err error) {
	err = c.Login(ctx, cfg.Username, cfg.Password)
	var required *easyconnect.PasswordChangeRequired
	if !errors.As(err, &required) {
		return err
	}
	defer func() {
		if err != nil {
			err = &stopReconnectError{err}
		}
	}()
	if cfg.passwordUI == nil && !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("网关要求修改密码，请在交互式终端重新连接（策略码 %d）", required.Code)
	}
	policy, err := c.PasswordPolicy(ctx)
	if err != nil {
		return err
	}
	next, err := cfg.requestPassword(ctx, policy, cfg.Password)
	if err != nil {
		return err
	}
	if err = c.ChangePassword(ctx, policy, cfg.Password, next); err != nil {
		return err
	}
	cfg.passwordChanged(next)
	if err = c.Login(ctx, cfg.Username, next); err != nil {
		return fmt.Errorf("密码已修改，但使用新密码登录失败：%w", err)
	}
	return nil
}

func promptTerminalPassword(ctx context.Context, policy easyconnect.PasswordPolicy, old string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("请在交互式终端运行以设置新密码")
	}
	terminal, err := beginPrompt(ctx)
	if err != nil {
		return "", err
	}
	defer terminal.close()
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	read := func(prompt string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, prompt)
		return terminal.read(ctx, fd)
	}
	return promptNewPassword(policy, old, read, os.Stderr)
}
