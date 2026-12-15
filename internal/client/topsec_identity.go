package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
)

func topsecDeviceID(explicit, path string) (string, error) {
	validate := func(s string) (string, error) {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != 16 {
			return "", errors.New("invalid TopSAP device identity; expected 32 hex characters")
		}
		return s, nil
	}
	if explicit != "" {
		return validate(explicit)
	}
	if b, err := os.ReadFile(path); err == nil {
		return validate(strings.TrimSpace(string(b)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	s := hex.EncodeToString(id[:])
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		b, e := os.ReadFile(path)
		if e != nil {
			return "", e
		}
		return validate(strings.TrimSpace(string(b)))
	}
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(s + "\n")
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	return s, nil
}
