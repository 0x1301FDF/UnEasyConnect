package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Opt in with a signed release DMG. Only replace a disposable application copy.
func TestInstallSignedDMG(t *testing.T) {
	image := os.Getenv("UNEASYCONNECT_TEST_DMG")
	if image == "" {
		t.Skip("set UNEASYCONNECT_TEST_DMG for the signed installer test")
	}
	app := filepath.Join(t.TempDir(), "UnEasyConnect.app")
	if err := exec.Command("/usr/bin/ditto", "/Applications/UnEasyConnect.app", app).Run(); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(app)
	if err != nil {
		t.Fatal(err)
	}
	if err = installPackage(t.Context(), image, filepath.Join(app, "Contents", "MacOS", "UnEasyConnect")); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Log(string(exit.Stderr))
		}
		t.Fatal(err)
	}
	after, err := os.Stat(app)
	if err != nil || os.SameFile(before, after) {
		t.Fatalf("bundle was not replaced: %v", err)
	}
	if err = exec.Command("/usr/bin/codesign", "--verify", "--strict", app).Run(); err != nil {
		t.Fatal(err)
	}
}
