//go:build linux || windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
)

func installPackage(ctx context.Context, archive, exe string) error {
	dir, err := os.MkdirTemp(filepath.Dir(exe), ".UnEasyConnect-*")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	next := filepath.Join(dir, filepath.Base(exe))
	file, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	defer os.Remove(next)
	err = unpackExecutable(archive, file)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runtime.GOOS != "windows" {
		return os.Rename(next, exe)
	}
	return replaceRunningExecutable(exe, next)
}
