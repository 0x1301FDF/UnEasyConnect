package systemtun

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWintunCache(t *testing.T) {
	// https://www.wintun.net/builds/wintun-0.14.1.zip
	// SHA256 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
	root := t.TempDir()
	for arch, want := range map[string]string{
		"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
		"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	} {
		dll, err := os.ReadFile(filepath.Join("wintun", arch+".dll"))
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(dll)) != want {
			t.Fatalf("unexpected Wintun binary for %s", arch)
		}
		path, err := cacheWintun(root, dll)
		if err != nil {
			t.Fatal(err)
		}
		if path != filepath.Join(root, runtime.GOARCH, "wintun.dll") {
			t.Fatal(path)
		}
		first, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cacheWintun(root, dll); err != nil {
			t.Fatal(err)
		}
		second, err := os.Stat(path)
		if err != nil || !os.SameFile(first, second) {
			t.Fatal("valid DLL replaced")
		}
		if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := cacheWintun(root, dll); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(got) != sha256.Sum256(dll) {
			t.Fatal("DLL not restored")
		}
	}
}

func TestWintunReplacesDifferentHashAtSamePath(t *testing.T) {
	root := t.TempDir()
	path, err := cacheWintun(root, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := cacheWintun(root, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if next != path {
		t.Fatalf("DLL path changed from %s to %s", path, next)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new" {
		t.Fatal("DLL not replaced")
	}
}

func TestConcurrentWintunCache(t *testing.T) {
	root := t.TempDir()
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			path, err := cacheWintun(root, []byte("test"))
			if err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != "test" {
				t.Fatal("incomplete DLL")
			}
		})
	}
}
