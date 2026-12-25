package cache

import (
	"os"
	"path/filepath"
	"testing"
)

const modeTestKey = "0123456789abcdef0123456789abcdef"

func cacheModes(t *testing.T, base string) (os.FileMode, os.FileMode) {
	t.Helper()
	dirInfo, err := os.Stat(filepath.Join(base, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(filepath.Join(base, "cache", modeTestKey))
	if err != nil {
		t.Fatal(err)
	}
	return dirInfo.Mode().Perm(), fileInfo.Mode().Perm()
}

func TestCache_EntryIsOwnerOnly(t *testing.T) {
	base := t.TempDir()
	Init(base)

	if err := GlobalManager.Set(modeTestKey, []byte("subscription body")); err != nil {
		t.Fatal(err)
	}

	dirMode, fileMode := cacheModes(t, base)
	if dirMode != 0o700 {
		t.Errorf("cache directory mode = %o, want 700", dirMode)
	}
	if fileMode != 0o600 {
		t.Errorf("cache file mode = %o, want 600", fileMode)
	}
}

func TestCache_ExistingEntriesTightened(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "cache")
	path := filepath.Join(dir, modeTestKey)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	Init(base)

	dirMode, fileMode := cacheModes(t, base)
	if dirMode != 0o700 {
		t.Errorf("existing cache directory mode = %o, want 700", dirMode)
	}
	if fileMode != 0o600 {
		t.Errorf("existing cache file mode = %o, want 600", fileMode)
	}
}
