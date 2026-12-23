package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Release archives contain a single executable. Never extract archive paths.
func unpackExecutable(archive string, dst io.Writer) error {
	const maxSize = 512 << 20
	invalid := errors.New("unexpected update archive")
	if strings.HasSuffix(archive, ".zip") {
		z, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer z.Close()
		if len(z.File) != 1 || z.File[0].Name != "UnEasyConnect.exe" || !z.File[0].Mode().IsRegular() || z.File[0].UncompressedSize64 == 0 || z.File[0].UncompressedSize64 > maxSize {
			return invalid
		}
		src, err := z.File[0].Open()
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(dst, src)
		return err
	}
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != "UnEasyConnect" || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > maxSize {
		return invalid
	}
	if _, err = io.Copy(dst, tr); err != nil {
		return err
	}
	if _, err = tr.Next(); err != io.EOF {
		return invalid
	}
	return nil
}

// Windows allows renaming the running image but not overwriting it. Keep
// the backup in the private staging directory, even if rollback fails.
func replaceRunningExecutable(exe, next string) error {
	backup := filepath.Join(filepath.Dir(next), "previous.exe.bak")
	if err := os.Rename(exe, backup); err != nil {
		return err
	}
	if err := os.Rename(next, exe); err != nil {
		return errors.Join(err, os.Rename(backup, exe))
	}
	// The running process may keep the old image locked until exit.
	os.Remove(backup)
	return nil
}
