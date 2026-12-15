package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/topsec"
)

type topsecCLI struct {
	*topsec.Client
	caPEM []byte
}

func (c *topsecCLI) Login(ctx context.Context, user, password string) error {
	return c.loginWithPasswordChange(ctx, user, password, func() (string, error) {
		return promptTerminalPassword(ctx, easyconnect.PasswordPolicy{Message: "天融信要求修改密码。输入新密码并确认；留空可取消。"}, password)
	})
}

func (c *topsecCLI) loginWithPasswordChange(ctx context.Context, user, password string, prompt func() (string, error)) error {
	err := c.loginOnce(ctx, user, password)
	var ae *topsec.AuthError
	if !errors.As(err, &ae) || !ae.RequiresPasswordChange() {
		return err
	}
	next, err := prompt()
	if err != nil {
		return err
	}
	if err := c.ChangePassword(ctx, user, password, next); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "天融信密码已修改。请更新配置中的 vpn.password；配置文件未自动修改。")
	if err := c.loginOnce(ctx, user, next); err != nil {
		return fmt.Errorf("密码已修改，但使用新密码登录失败：%w", err)
	}
	return nil
}

func (c *topsecCLI) loginOnce(ctx context.Context, user, password string) error {
	err := c.Client.Login(ctx, user, password, c.caPEM)
	var ae *topsec.AuthError
	if !errors.As(err, &ae) || ae.Code != -40026 {
		return err
	}
	captcha, err := c.FetchCaptcha(ctx, c.caPEM)
	if err != nil {
		return err
	}
	answer, err := authenticationChallenge(ctx, easyconnect.Challenge{Kind: "captcha", Image: captcha.Image})
	if err != nil {
		return err
	}
	return c.LoginWithCaptcha(ctx, user, password, answer, c.caPEM)
}

func (c *topsecCLI) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Logout(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "TopSAP logout could not be confirmed:", err)
	}
	c.Client.Close()
}
