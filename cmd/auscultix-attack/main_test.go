package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIContractAndExitCodes(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "auscultix-attack-test.exe")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	// 1. version command
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "(contract 1)") {
		t.Fatalf("version failed: err=%v out=%s", err, out)
	}

	// 2. missing inputs -> exit code 2
	cmdMissing := exec.Command(bin)
	if err := cmdMissing.Run(); err == nil || cmdMissing.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected exit 2 on missing input, got %v", err)
	}

	// 3. valid input -> exit code 0 + atomic file write
	dir := t.TempDir()
	sastPath := filepath.Join(dir, "sast.json")
	outPath := filepath.Join(dir, "out.json")
	_ = os.WriteFile(sastPath, []byte(`{"findings":[{"id":"1","ruleId":"js-sqli-taint","type":"VULNERABILITY","severity":"CRITICAL","language":"javascript","file":"a.js","line":5,"cwe":"CWE-89","taintPath":[{"line":4,"code":"req.query.q","kind":"source"}]}]}`), 0644)

	if out, err := exec.Command(bin, "-sast", sastPath, "-o", "json="+outPath).CombinedOutput(); err != nil {
		t.Fatalf("valid run failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(raw), `"CAPEC-66"`) {
		t.Fatalf("unexpected output file: err=%v len=%d", err, len(raw))
	}

	// 4. quality gate on reachable CRITICAL -> exit code 1
	cmdGate := exec.Command(bin, "-sast", sastPath, "-quality-gate", "-o", "json="+outPath)
	if err := cmdGate.Run(); err == nil || cmdGate.ProcessState.ExitCode() != 1 {
		t.Fatalf("expected exit 1 on quality-gate failure, got %v", err)
	}
}
