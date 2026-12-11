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

func TestBuiltinData(t *testing.T) {
	k, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for cwe, e := range k.Entries {
		if e.Name == "" || e.Category == "" || len(e.CAPEC) == 0 || len(e.ATTACK) == 0 || len(e.ProbeVectors) == 0 || len(e.ExpectedOracles) == 0 {
			t.Errorf("%s is not complete", cwe)
		}
	}
	for a, to := range k.aliases {
		if _, ok := k.Entries[a]; ok {
			t.Errorf("%s has knowledge of its own and is an alias", a)
		}
		if _, ok := k.Entries[to]; !ok {
			t.Errorf("%s leads to %s, which is not there", a, to)
		}
	}
}

func TestUserRules(t *testing.T) {
	load := func(files ...string) (*KnowledgeBase, error) {
		k, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for i, text := range files {
			_ = os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".json"), []byte(text), 0644)
		}
		return k, k.LoadCustomRules([]string{dir})
	}
	k, err := load(`{"format":"auscultix-attack/1","rules":[{"cwe":"89","name":"mine"}],"profiles":[{"name":"mqtt","mutators":["m"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if e := k.Entries["CWE-89"]; e.Name != "mine" || len(e.CAPEC) == 0 {
		t.Errorf("a change of the name loses the rest: %+v", e)
	}
	for _, p := range k.Profiles {
		if p.Name == "mqtt" && (len(p.Mutators) != 1 || p.FuzzSurface != "mqtt-packet") {
			t.Errorf("profile: %+v", p)
		}
	}
	for _, bad := range []string{
		`{"format":"auscultix-attack/2"}`, `{"rule":[]}`, `{"rules":[{"cwe":"CWE-1","categroy":"fuzz"}]}`, `{"rules":[{"name":"x"}]}`,
		`{"rules":[{"cwe":"CWE-1","category":"other"}]}`, `{"profiles":[{"name":"x"}]}`, `{"tools":[{"tool":"x"}]}`, `{"environments":[{"name":"x"}]}`,
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if e, cwe := k.LookupAny([]string{"CWE-9999", "CWE-564", "CWE-79"}, "", ""); e.CWE != "CWE-79" || cwe != "CWE-79" {
		t.Errorf("a known CWE comes before a related one: %s %s", e.CWE, cwe)
	}
	if e, cwe := k.LookupAny([]string{"CWE-9999", "CWE-564"}, "", ""); e.CWE != "CWE-89" || cwe != "CWE-564" {
		t.Errorf("related: %s %s", e.CWE, cwe)
	}
}
