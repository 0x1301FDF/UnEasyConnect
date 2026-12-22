package systemtun

import (
	"os"
	"os/exec"
	"testing"

	"golang.zx2c4.com/wintun"
)

// Run in a child so Windows releases the mapped DLL before TempDir cleanup.
// Exercise the real lazy loader without creating an adapter or requiring UAC.
func TestWintunLoad(t *testing.T) {
	if os.Getenv("UEC_TEST_WINTUN_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWintunLoad$")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "UEC_TEST_WINTUN_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	path, err := cacheWintun(root, wintunDLL)
	if err != nil {
		t.Fatal(err)
	}
	if err := loadWintun(path); err != nil {
		t.Fatal(err)
	}
	if wintun.Version() == "unknown" {
		t.Fatal("Wintun loader could not resolve embedded module")
	}
}
