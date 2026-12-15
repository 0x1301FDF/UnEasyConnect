package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTopsecIdentityPersistsAndRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity")
	a, err := topsecDeviceID("", path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := topsecDeviceID("", path)
	if err != nil || a != b {
		t.Fatal("identity changed on restart")
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("identity permissions")
	}
	os.WriteFile(path, []byte("corrupt"), 0600)
	if _, err := topsecDeviceID("", path); err == nil {
		t.Fatal("silently replaced corrupted identity")
	}
	const explicit = "00112233445566778899aabbccddeeff"
	if got, err := topsecDeviceID(explicit, path); err != nil || got != explicit {
		t.Fatal("explicit identity not used")
	}
}
