package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"auscultix-attack/internal/fsx"
)

const sastOne = `{"findings":[{"id":"1","ruleId":"js-sqli-taint","type":"VULNERABILITY","severity":"CRITICAL","language":"javascript","file":"a.js","line":5,"cwe":"CWE-89","taintPath":[{"line":4,"code":"req.query.q","kind":"source"}]}]}`

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// stderrOnlyProgressOrError checks the contract: standard error carries PROGRESS lines and error messages only.
func stderrOnlyProgressOrError(t *testing.T, stderr string) {
	t.Helper()
	for _, ln := range strings.Split(strings.TrimRight(stderr, "\n"), "\n") {
		if ln == "" || strings.HasPrefix(ln, "PROGRESS ") || strings.HasPrefix(ln, "error: ") {
			continue
		}
		t.Errorf("unexpected stderr line %q", ln)
	}
}

func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-version"}} {
		code, out, _ := runCLI(args...)
		if code != 0 || out != "auscultix-attack "+version+" (contract 1)\n" {
			t.Fatalf("%v: code=%d out=%q", args, code, out)
		}
	}
}

func TestRunUsageErrorsExit2(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	for _, args := range [][]string{
		{},
		{"-no-such-flag"},
		{"-sast", sast, "-o", "xml"},
		{"-sast", sast, "-o", "pdf=" + filepath.Join(dir, "x.pdf")},
	} {
		if code, _, stderr := runCLI(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "x.pdf")); err == nil {
		t.Error("output written although the format was refused")
	}
}

func TestRunFailuresExit1(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	badJSON := write(t, dir, "bad.json", `{"findings": [ {"id": `)
	wrongType := write(t, dir, "wrong.json", `{"findings": "not a list", "matches": 7}`)
	missing := filepath.Join(dir, "missing.json")

	// pack whose manifest names a file outside the pack
	trav := filepath.Join(dir, "pack-trav")
	write(t, trav, "manifest.json", `{"kind":"attack","schema":1,"version":"x","files":{"../s.json":"00"}}`)
	// pack whose file does not match its sha256
	mism := filepath.Join(dir, "pack-mism")
	write(t, mism, "kb.json", `{}`)
	write(t, mism, "manifest.json", `{"kind":"attack","schema":1,"version":"x","files":{"kb.json":"`+strings.Repeat("0", 64)+`"}}`)
	// pack with an unknown schema
	schema := filepath.Join(dir, "pack-schema")
	write(t, schema, "manifest.json", `{"kind":"attack","schema":99,"files":{}}`)
	// broken manifest
	broken := filepath.Join(dir, "pack-broken")
	write(t, broken, "manifest.json", "\xef\xbb\xbf{not json")

	cases := map[string][]string{
		"missing sast":       {"-sast", missing},
		"truncated sast":     {"-sast", badJSON},
		"wrong type sbom":    {"-sbom", wrongType},
		"truncated iface":    {"-iface", badJSON},
		"missing pack":       {"-sast", sast, "-pack", filepath.Join(dir, "nopack")},
		"pack traversal":     {"-sast", sast, "-pack", trav},
		"pack sha mismatch":  {"-sast", sast, "-pack", mism},
		"pack schema":        {"-sast", sast, "-pack", schema},
		"pack broken":        {"-sast", sast, "-pack", broken},
		"missing user rules": {"-sast", sast, "-rules", missing},
		"bad user rules":     {"-sast", sast, "-rules", badJSON},
	}
	for name, args := range cases {
		out := filepath.Join(dir, "out-"+strings.ReplaceAll(name, " ", "-")+".json")
		code, _, stderr := runCLI(append(args, "-o", "json="+out)...)
		if code != 1 {
			t.Errorf("%s: exit %d, want 1 (%s)", name, code, stderr)
		}
		if !strings.Contains(stderr, "error: ") {
			t.Errorf("%s: no error message on stderr", name)
		}
		stderrOnlyProgressOrError(t, stderr)
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: output file written on failure", name)
		}
	}
}

func TestRunOutputHeaderAndAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	out := filepath.Join(dir, "deep", "out.json")
	code, stdout, stderr := runCLI("-sast", sast, "-o", "json="+out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout should be empty when writing to a file, got %q", stdout)
	}
	stderrOnlyProgressOrError(t, stderr)
	if !strings.Contains(stderr, "PROGRESS 100 ") {
		t.Error("no PROGRESS 100 line")
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var head map[string]any
	if err := json.Unmarshal(raw, &head); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"tool": "auscultix-attack", "toolVersion": version, "engine": "auscultix-attack", "version": version} {
		if head[k] != want {
			t.Errorf("header %s = %v, want %s", k, head[k], want)
		}
	}
	if _, ok := head["scenarios"].([]any); !ok {
		t.Error("scenarios missing")
	}
	ents, _ := os.ReadDir(filepath.Dir(out))
	if len(ents) != 1 {
		t.Errorf("temp files left: %v", ents)
	}
}

func TestRunTableMarkdownStdout(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	code, stdout, _ := runCLI("-sast", sast, "-o", "table")
	if code != 0 || !strings.HasPrefix(stdout, "auscultix-attack "+version) {
		t.Fatalf("table: code=%d out=%q", code, stdout)
	}
	code, stdout, _ = runCLI("-sast", sast, "-o", "MD")
	if code != 0 || !strings.HasPrefix(stdout, "# Penetration & Fuzz Test Scenarios") {
		t.Fatalf("markdown: code=%d out=%.80q", code, stdout)
	}
}

func TestRunHostileInputs(t *testing.T) {
	dir := t.TempDir()
	// a huge single-line report, control bytes and traversal-looking file names must not break the run
	var b strings.Builder
	b.WriteString(`{"findings":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":"x","ruleId":"js-sqli-taint","severity":"HIGH","language":"javascript","file":"../../../etc/passwd\u0000` + strings.Repeat("A", 200) + `","line":-1,"cwe":"CWE-89;CWE-x","message":"` + strings.Repeat("\\u001b[31m", 50) + `"}`)
	}
	b.WriteString(`]}`)
	sast := write(t, dir, "huge.json", b.String())
	iface := write(t, dir, "iface.json", `{"interfaces":[{"id":"IF-1","kind":"http","name":"`+strings.Repeat("é", 100000)+`","endpoint":"..\\..\\x"}],"unknownKey":{"deep":[[[[[1]]]]]}}`)
	empty := write(t, dir, "empty.json", `{}`)
	out := filepath.Join(dir, "out.json")
	code, _, stderr := runCLI("-sast", sast, "-iface", iface, "-sbom", empty, "-include-drafts", "-o", "json="+out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var rep map[string]any
	raw, _ := os.ReadFile(out)
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	// null JSON values are accepted as an empty report
	null := write(t, dir, "null.json", `null`)
	if code, _, stderr := runCLI("-sast", null, "-o", "json="+out); code != 0 {
		t.Fatalf("null report: exit %d: %s", code, stderr)
	}
}

func TestRunUserRulesFolder(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	rules := filepath.Join(dir, "rules")
	write(t, rules, "a.json", `{"format":"auscultix-attack/1"}`)
	out := filepath.Join(dir, "out.json")
	if code, _, stderr := runCLI("-sast", sast, "-rules", rules, "-o", "json="+out); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestSignedPackAccepted(t *testing.T) {
	dir := t.TempDir()
	sast := write(t, dir, "s.json", sastOne)
	pack := filepath.Join(dir, "pack")
	body := `{"format":"auscultix-attack/1"}`
	write(t, pack, "kb.json", body)
	write(t, pack, "manifest.json", `{"kind":"attack","schema":1,"version":"2099.1.1","files":{"kb.json":"`+fsx.SHA256Hex([]byte(body))+`"}}`)
	out := filepath.Join(dir, "out.json")
	if code, _, stderr := runCLI("-sast", sast, "-pack", pack, "-o", "json="+out); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	raw, _ := os.ReadFile(out)
	if !strings.Contains(string(raw), `"packVersion": "2099.1.1"`) {
		t.Error("pack version not in the report")
	}
}
