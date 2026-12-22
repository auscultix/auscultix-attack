package fsx

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "out.json")
	if err := WriteFileAtomic(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatalf("got %q", b)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("temp files left: %v", ents)
	}
}

func TestWriteAtomicFailureKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out.json")
	_ = os.WriteFile(p, []byte("old"), 0o644)
	err := WriteAtomic(p, func(w io.Writer) error {
		_, _ = w.Write([]byte("half"))
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if b, _ := os.ReadFile(p); string(b) != "old" {
		t.Fatalf("old file changed: %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func TestSHA256(t *testing.T) {
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := SHA256Hex(nil); got != empty {
		t.Fatal(got)
	}
	p := filepath.Join(t.TempDir(), "e")
	_ = os.WriteFile(p, nil, 0o644)
	if got, err := SHA256File(p); err != nil || got != empty {
		t.Fatal(got, err)
	}
	if _, err := SHA256File(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for a missing file")
	}
}

func TestParseOutSpec(t *testing.T) {
	cases := []struct{ in, f, p string }{
		{"json", "json", ""},
		{" JSON = out.json ", "json", "out.json"},
		{"markdown=C:\\a=b\\x.md", "markdown", "C:\\a=b\\x.md"},
		{"", "", ""},
	}
	for _, c := range cases {
		if f, p := ParseOutSpec(c.in); f != c.f || p != c.p {
			t.Errorf("%q: got %q %q", c.in, f, p)
		}
	}
}

func TestReadJSONHostile(t *testing.T) {
	dir := t.TempDir()
	var v map[string]any
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte("{\"a\": [1,2"), 0o644)
	if err := ReadJSON(bad, &v); err == nil {
		t.Fatal("expected error for truncated JSON")
	}
	huge := filepath.Join(dir, "huge.json")
	_ = os.WriteFile(huge, []byte(`{"a":"`+strings.Repeat("x", 4<<20)+`"}`), 0o644)
	if err := ReadJSON(huge, &v); err != nil || len(v["a"].(string)) != 4<<20 {
		t.Fatal("huge single-line JSON not read", err)
	}
	deep := filepath.Join(dir, "deep.json")
	_ = os.WriteFile(deep, []byte(strings.Repeat("[", 20000)+strings.Repeat("]", 20000)), 0o644)
	var a any
	if err := ReadJSON(deep, &a); err == nil {
		t.Fatal("expected depth error for very deep nesting")
	}
}

func TestProgressClamp(t *testing.T) {
	var b bytes.Buffer
	ProgressTo(&b, 150, "done %d", 3)
	ProgressTo(&b, -5, "start")
	if b.String() != "PROGRESS 100 done 3\nPROGRESS 0 start\n" {
		t.Fatalf("got %q", b.String())
	}
}
