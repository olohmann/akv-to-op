package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConfigPermWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions only")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("op-vault: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := configPermWarning(path); msg != "" {
		t.Errorf("0600 must not warn, got %q", msg)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := configPermWarning(path); msg == "" {
		t.Error("0644 must warn")
	}
}
