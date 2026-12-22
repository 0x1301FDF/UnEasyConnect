package systemtun

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Replace the fixed per-architecture DLL only after the new file is complete.
func cacheWintun(root string, dll []byte) (string, error) {
	sum := sha256.Sum256(dll)
	dir := filepath.Join(root, runtime.GOARCH)
	path := filepath.Join(dir, "wintun.dll")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	matches := func() bool {
		f, err := os.Open(path)
		if err != nil {
			return false
		}
		defer f.Close()
		return checkWintun(f, len(dll), sum) == nil
	}
	if matches() {
		return path, nil
	}
	f, err := os.CreateTemp(dir, "wintun-*.tmp")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(dll)
	if closeErr := f.Close(); err != nil {
		return "", err
	} else if closeErr != nil {
		return "", closeErr
	}
	// Another process may already have published and loaded the same DLL.
	if err := os.Rename(f.Name(), path); err != nil && !matches() {
		return "", err
	}
	return path, nil
}

func checkWintun(r io.Reader, size int, want [sha256.Size]byte) error {
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(r, int64(size)+1)); err != nil {
		return err
	}
	if [sha256.Size]byte(h.Sum(nil)) != want {
		return errors.New("wintun.dll SHA-256 校验失败")
	}
	return nil
}
