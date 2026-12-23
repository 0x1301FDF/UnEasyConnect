package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func validateDeviceID(s string) (string, error) {
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 16 {
		return "", errors.New("invalid VPN device identity; expected 32 hex characters")
	}
	return s, nil
}

func persistentDeviceID(explicit, profile, suffix string) (string, error) {
	path := profile + suffix
	if explicit != "" {
		return validateDeviceID(explicit)
	}
	if b, err := os.ReadFile(path); err == nil {
		return validateDeviceID(strings.TrimSpace(string(b)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	s := hex.EncodeToString(id[:])
	f, err := os.CreateTemp(filepath.Dir(path), ".device-id-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(s + "\n")
	if err == nil {
		if info, e := os.Stat(profile); e == nil {
			err = preserveProfileOwner(f, info)
		}
	}
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	// Publish only complete IDs, even if two clients start simultaneously.
	if err = os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		b, e := os.ReadFile(path)
		if e != nil {
			return "", e
		}
		return validateDeviceID(strings.TrimSpace(string(b)))
	}
	return s, err
}
