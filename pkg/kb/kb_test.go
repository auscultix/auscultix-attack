package kb

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPackErrors(t *testing.T) {
	dir := t.TempDir()
	// Missing manifest
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for missing manifest.json")
	}

	// Unsupported schema
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"kind":"attack","schema":99,"version":"1.0"}`), 0644)
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for unsupported schema")
	}

	// SHA-256 mismatch
	_ = os.WriteFile(filepath.Join(dir, "rules.json"), []byte(`[]`), 0644)
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"kind":"attack","schema":1,"version":"1.0","files":{"rules.json":"deadbeef"}}`), 0644)
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for sha256 mismatch")
	}

	// Valid pack
	sum := sha256.Sum256([]byte(`[]`))
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"kind":"attack","schema":1,"version":"2026.12.10.2","files":{"rules.json":"`+hex.EncodeToString(sum[:])+`"}}`), 0644)
	k, err := Load(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if k.PackVersion != "2026.12.10.2" {
		t.Errorf("expected version 2026.12.10.2, got %s", k.PackVersion)
	}
}
