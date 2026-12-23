package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"

	"golang.org/x/sys/unix"
)

func installPackage(ctx context.Context, image, exe string) error {
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if filepath.Ext(app) != ".app" || filepath.Join(app, "Contents", "MacOS", "UnEasyConnect") != exe {
		return errors.New("expected installed application bundle")
	}
	info, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", app).CombinedOutput()
	if err != nil {
		return err
	}
	team := regexp.MustCompile(`(?m)^TeamIdentifier=([A-Z0-9]{10})$`).FindSubmatch(info)
	if team == nil {
		return errors.New("missing signing team")
	}
	mount, err := os.MkdirTemp("", "UnEasyConnect-mount-*")
	if err != nil {
		return err
	}
	defer os.Remove(mount)
	if _, err = exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, image).Output(); err != nil {
		return err
	}
	defer exec.Command("/usr/bin/hdiutil", "detach", mount).Run()
	work, err := os.MkdirTemp(filepath.Dir(app), ".UnEasyConnect-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	next := filepath.Join(work, "UnEasyConnect.app")
	if _, err = exec.CommandContext(ctx, "/usr/bin/ditto", filepath.Join(mount, "UnEasyConnect.app"), next).Output(); err != nil {
		return err
	}
	requirement := `=anchor apple generic and identifier "io.github.nemoalex.uneasyconnect" and certificate leaf[subject.OU] = "` + string(team[1]) + `"`
	if _, err = exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R", requirement, next).Output(); err != nil {
		return err
	}
	return unix.RenamexNp(next, app, unix.RENAME_SWAP)
}
