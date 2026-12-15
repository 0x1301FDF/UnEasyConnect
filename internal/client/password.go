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

func promptNewPassword(policy easyconnect.PasswordPolicy, old string, read func(string) (string, error), out io.Writer) (string, error) {
	fmt.Fprintln(out, "VPN requires a password change.")
	if policy.Message != "" {
		fmt.Fprintln(out, policyText(policy.Message))
	}
	for {
		password, err := read("New password: ")
		if err != nil {
			return "", err
		}
		if password == "" {
			return "", errors.New("password change cancelled")
		}
		if password == old || utf8.RuneCountInString(password) < policy.MinLength {
			fmt.Fprintln(out, "Use a different password meeting the minimum length.")
			continue
		}
		confirm, err := read("Confirm new password: ")
		if err != nil {
			return "", err
		}
		if password != confirm {
			fmt.Fprintln(out, "Passwords do not match; try again.")
			continue
		}
		return password, nil
	}
}

func loginInteractivePassword(ctx context.Context, c *easyconnect.Client, user string, password *string) (err error) {
	err = c.Login(ctx, user, *password)
	var required *easyconnect.PasswordChangeRequired
	if !errors.As(err, &required) {
		return err
	}
	defer func() {
		if err != nil {
			err = &stopReconnectError{err}
		}
	}()
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("%w; run in an interactive terminal to set a new password", err)
	}
	policy, err := c.PasswordPolicy(ctx)
	if err != nil {
		return err
	}
	next, err := promptTerminalPassword(ctx, policy, *password)
	if err != nil {
		return err
	}
	if err = c.ChangePassword(ctx, policy, *password, next); err != nil {
		return err
	}
	*password = next // Retain the changed credential for subsequent sessions.
	fmt.Fprintln(os.Stderr, "Password changed. Update password in your configuration file before the next run; the file was not modified.")
	if err = c.Login(ctx, user, next); err != nil {
		return fmt.Errorf("password changed, but login with the new password failed: %w", err)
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
