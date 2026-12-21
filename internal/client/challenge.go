package client

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/term"
	"os"
	"uneasyconnect/internal/easyconnect"
)

type ChallengeUI interface {
	PromptChallenge(context.Context, string, easyconnect.Challenge) (string, error)
}

func (cfg *Config) challenge(ctx context.Context, ch easyconnect.Challenge) (string, error) {
	if cfg.session != nil && cfg.session.manager.ChallengeUI != nil {
		answer, err := cfg.session.manager.ChallengeUI.PromptChallenge(ctx, cfg.profilePath, ch)
		if err != nil && ch.Kind != "hid_register" {
			return "", &stopReconnectError{err}
		}
		return answer, err
	}
	return authenticationChallenge(ctx, ch)
}

func authenticationChallenge(ctx context.Context, ch easyconnect.Challenge) (answer string, err error) {
	defer func() {
		if err != nil && ch.Kind != "hid_register" {
			err = &stopReconnectError{err}
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("additional authentication requires an interactive terminal")
	}
	prompt, err := beginPrompt(ctx)
	if err != nil {
		return "", err
	}
	defer prompt.close()
	if ch.Kind == "hid_register" {
		fmt.Fprint(os.Stderr, "EasyConnect hardware ID verification failed. Submit this device for approval? [y/N]: ")
		return prompt.readLine(ctx)
	}
	if ch.Kind == "captcha" {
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
		fmt.Fprintln(os.Stderr, "Open captcha image:", f.Name())
	}
	fmt.Fprintf(os.Stderr, "%s code: ", ch.Kind)
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	return prompt.read(ctx, fd)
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

func (p *terminalPrompt) readLine(ctx context.Context) (string, error) {
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	pending := make(chan struct{})
	go func() {
		defer close(pending)
		var buf [1]byte
		var out []byte
		for len(out) < 64 {
			n, e := os.Stdin.Read(buf[:])
			if n > 0 {
				if buf[0] == '\n' {
					break
				}
				if buf[0] != '\r' {
					out = append(out, buf[0])
				}
			}
			if e != nil {
				done <- result{string(out), e}
				return
			}
		}
		done <- result{string(out), nil}
	}()
	select {
	case <-ctx.Done():
		p.pending = pending
		return "", ctx.Err()
	case r := <-done:
		if r.err != nil && len(r.value) == 0 {
			return "", errors.New("cannot read terminal input")
		}
		return r.value, ctx.Err()
	}
}
