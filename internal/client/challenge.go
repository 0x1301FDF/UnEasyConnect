package client

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"strconv"
	"strings"
	"uneasyconnect/internal/easyconnect"
)

type ChallengeUI interface {
	PromptChallenge(context.Context, string, easyconnect.Challenge) (string, error)
}

func (cfg *Config) challenge(ctx context.Context, ch easyconnect.Challenge) (string, error) {
	if cfg.session != nil && cfg.session.manager.ChallengeUI != nil {
		answer, err := cfg.session.manager.ChallengeUI.PromptChallenge(ctx, cfg.profilePath, ch)
		if err != nil {
			return "", &stopReconnectError{err}
		}
		return answer, err
	}
	return authenticationChallenge(ctx, ch)
}

func authenticationChallenge(ctx context.Context, ch easyconnect.Challenge) (answer string, err error) {
	defer func() {
		if err != nil {
			err = &stopReconnectError{err}
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		if ch.Kind == "domain" {
			return "", errors.New("多个认证域，请配置 vpn.atrust.auth_domain 或使用交互式终端")
		}
		return "", errors.New("additional authentication requires an interactive terminal")
	}
	prompt, err := beginPrompt(ctx)
	if err != nil {
		return "", err
	}
	defer prompt.close()
	if ch.Kind == "captcha" || ch.Kind == "click-captcha" {
		f, err := os.CreateTemp("", "uneasyconnect-captcha-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		if _, err = f.Write(ch.Image); err != nil {
			f.Close()
			return "", err
		}
		f.Close()
		fmt.Fprintln(os.Stderr, "Open captcha image:", f.Name(), "（输入 /refresh 换一张）")
	}
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	if ch.Kind == "domain" || ch.Kind == "device" {
		return promptSelection(ch, os.Stderr, func() (string, error) { return prompt.read(ctx, fd) })
	}
	if ch.LoginURL != "" {
		fmt.Fprintf(os.Stderr, "请核对登录站点并在浏览器中打开以下链接：\n%s\n粘贴本次登录的完整 HTTPS 网关回调地址（输入隐藏，留空取消，请勿分享）：", ch.LoginURL)
		return prompt.read(ctx, fd)
	}
	if ch.Recipient != "" {
		fmt.Fprintln(os.Stderr, "短信接收号码", ch.Recipient)
	}
	if ch.Kind == "click-captcha" {
		fmt.Fprint(os.Stderr, "Enter ordered pixel coordinates from the top left, e.g. [[12,34],[56,78]]: ")
	} else {
		fmt.Fprintf(os.Stderr, "%s code: ", ch.Kind)
	}
	answer, err = prompt.read(ctx, fd)
	return terminalAnswer(ch.Kind, answer, err)
}

func terminalAnswer(kind, answer string, err error) (string, error) {
	if err == nil && (kind == "captcha" || kind == "click-captcha") && strings.TrimSpace(answer) == "/refresh" {
		return "", easyconnect.ErrRefreshCaptcha
	}
	return answer, err
}

// All protocols share stdin. If cancellation interrupts a blocking read,
// retain the slot until that reader exits so it cannot consume another answer.
var terminalSlot = make(chan struct{}, 1)

type terminalPrompt struct{ pending chan struct{} }

func beginPrompt(ctx context.Context) (*terminalPrompt, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case terminalSlot <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		<-terminalSlot
		return nil, err
	}
	if s, ok := ctx.Value(sessionKey{}).(*session); ok {
		fmt.Fprintf(os.Stderr, "[%s] ", s.label)
	}
	return &terminalPrompt{}, nil
}
func (p *terminalPrompt) close() {
	if p.pending == nil {
		<-terminalSlot
		return
	}
	go func() { <-p.pending; <-terminalSlot }()
}
func (p *terminalPrompt) read(ctx context.Context, fd int) (string, error) {
	type result struct {
		value []byte
		err   error
	}
	done := make(chan result, 1)
	pending := make(chan struct{})
	go func() { defer close(pending); b, e := term.ReadPassword(fd); done <- result{b, e} }()
	defer fmt.Fprintln(os.Stderr)
	select {
	case <-ctx.Done():
		p.pending = pending
		return "", ctx.Err()
	case r := <-done:
		if r.err != nil {
			return "", errors.New("cannot read terminal input")
		}
		return string(r.value), ctx.Err()
	}
}

func promptSelection(ch easyconnect.Challenge, out io.Writer, read func() (string, error)) (string, error) {
	if ch.Required < 1 || ch.Required > len(ch.Choices) {
		return "", errors.New("无效的选项数量")
	}
	if ch.Kind == "domain" {
		fmt.Fprintln(out, "请选择认证域")
	} else {
		fmt.Fprintf(out, "可信设备数量已达上限，请选择 %d 台旧设备解绑。\n", ch.Required)
	}
	for i, label := range ch.Choices {
		fmt.Fprintf(out, "%d) %s\n", i+1, label)
	}
	for {
		fmt.Fprint(out, "输入编号（多个用英文逗号分隔，留空取消）：")
		line, err := read()
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return "", context.Canceled
		}
		seen := map[int]bool{}
		var labels []string
		parts := strings.Split(line, ",")
		for _, v := range parts {
			n, e := strconv.Atoi(strings.TrimSpace(v))
			if e != nil || n < 1 || n > len(ch.Choices) || seen[n] {
				break
			}
			seen[n] = true
			labels = append(labels, ch.Choices[n-1])
		}
		if len(labels) != ch.Required || len(labels) != len(parts) {
			fmt.Fprintln(out, "请按要求输入有效且不重复的编号。")
			continue
		}
		if ch.Kind == "device" {
			fmt.Fprintf(out, "将解绑以下设备：\n%s\n确认解绑？[y/N] ", strings.Join(labels, "\n"))
			yes, err := read()
			if err != nil {
				return "", err
			}
			if !strings.EqualFold(strings.TrimSpace(yes), "y") {
				return "", context.Canceled
			}
		}
		return line, nil
	}
}
