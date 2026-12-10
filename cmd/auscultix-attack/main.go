package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
	"auscultix-attack/pkg/scenario"
)

const version = "0.1.0"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("auscultix-attack %s (contract 1)\n", version)
		return
	}

	var (
		sastPath  string
		sbomPath  string
		ifacePath string
		packDir   string
		rulesDirs stringSliceFlag
		outSpec   string
		gate          bool
		showVer       bool
		includeDrafts bool
	)

	fs := flag.NewFlagSet("auscultix-attack", flag.ContinueOnError)
	fs.StringVar(&sastPath, "sast", "", "path to auscultix-sast JSON report")
	fs.StringVar(&sbomPath, "sbom", "", "path to auscultix-sbom match/scan JSON report")
	fs.StringVar(&ifacePath, "iface", "", "path to auscultix-iface JSON report")
	fs.StringVar(&packDir, "pack", "", "directory containing CAPEC/ATT&CK knowledge pack")
	fs.Var(&rulesDirs, "rules", "custom JSON attack rules/profiles file or directory (repeatable)")
	fs.StringVar(&outSpec, "o", "json", "output format: json, table, markdown (optional =filepath)")
	fs.BoolVar(&gate, "quality-gate", false, "exit 1 if reachable CRITICAL scenario exists")
	fs.BoolVar(&showVer, "version", false, "print version and exit")
	fs.BoolVar(&includeDrafts, "include-drafts", false, "include probeTemplate, harnessDraft, and fuzz seeds")

	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if showVer {
		fmt.Printf("auscultix-attack %s (contract 1)\n", version)
		return
	}
	if sastPath == "" && sbomPath == "" && ifacePath == "" {
		fmt.Fprintln(os.Stderr, "error: at least one of -sast, -sbom, or -iface is required")
		os.Exit(2)
	}

	start := time.Now()
	fmt.Fprintln(os.Stderr, "PROGRESS 10 지식 베이스(CWE-CAPEC-ATT&CK) 로드 중")
	knowledge, err := kb.Load(packDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if len(rulesDirs) > 0 {
		customProfiles, err := knowledge.LoadCustomRules(rulesDirs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: loading -rules: %v\n", err)
			os.Exit(2)
		}
		scenario.RegisterProtocolProfileRules(customProfiles)
	}

	var bundle scenario.InputBundle
	if sastPath != "" {
		var r model.SASTReport
		if err := readJSON(sastPath, &r); err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -sast: %v\n", err)
			os.Exit(2)
		}
		bundle.SAST = &r
	}
	if sbomPath != "" {
		var r model.ScanReport
		if err := readJSON(sbomPath, &r); err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -sbom: %v\n", err)
			os.Exit(2)
		}
		bundle.SBOM = &r
	}
	if ifacePath != "" {
		var r model.IfaceReport
		if err := readJSON(ifacePath, &r); err != nil {
			fmt.Fprintf(os.Stderr, "error: reading -iface: %v\n", err)
			os.Exit(2)
		}
		bundle.Iface = &r
	}

	fmt.Fprintln(os.Stderr, "PROGRESS 50 공격 표면 및 CAPEC/ATT&CK 시나리오 생성 중")
	scenarios, summary := scenario.Build(bundle, knowledge, scenario.BuildOptions{IncludeDrafts: includeDrafts})

	rep := model.Report{
		Tool:        "auscultix-attack",
		ToolVersion: version,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		DurationMs:  time.Since(start).Milliseconds(),
		PackVersion: knowledge.PackVersion,
		Summary:     summary,
		Scenarios:   scenarios,
	}

	format, outPath := parseOutSpec(outSpec)
	var rendered []byte
	switch format {
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
		if err == nil {
			rendered = append(rendered, '\n')
		}
	case "table":
		rendered = []byte(renderTable(rep))
	case "markdown", "md":
		rendered = []byte(renderMarkdown(rep))
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported output format %q\n", format)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: serialize output: %v\n", err)
		os.Exit(2)
	}

	fmt.Fprintf(os.Stderr, "PROGRESS 100 시나리오 생성 완료 (%d건)\n", len(scenarios))
	if outPath != "" {
		if err := writeAtomic(outPath, rendered); err != nil {
			fmt.Fprintf(os.Stderr, "error: write output: %v\n", err)
			os.Exit(2)
		}
	} else {
		_, _ = os.Stdout.Write(rendered)
	}

	if gate {
		for _, sc := range scenarios {
			if sc.Priority == "CRITICAL" && sc.Reachable {
				os.Exit(1)
			}
		}
	}
}

func readJSON(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func parseOutSpec(spec string) (format, path string) {
	if eq := strings.IndexByte(spec, '='); eq >= 0 {
		return strings.ToLower(strings.TrimSpace(spec[:eq])), strings.TrimSpace(spec[eq+1:])
	}
	return strings.ToLower(strings.TrimSpace(spec)), ""
}

func writeAtomic(outPath string, data []byte) error {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", outPath, os.Getpid())
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func renderTable(rep model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "auscultix-attack %s — scenarios=%d (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d, reachable=%d)\n",
		rep.ToolVersion, rep.Summary.Total, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Reachable)
	for _, sc := range rep.Scenarios {
		var capecs, attacks []string
		for _, c := range sc.CAPEC {
			capecs = append(capecs, c.ID)
		}
		for _, a := range sc.ATTACK {
			attacks = append(attacks, a.TechniqueID)
		}
		fmt.Fprintf(&b, "[%s] %-11s %-18s CAPEC=%s ATT&CK=%s %s\n",
			sc.Priority, sc.Category, sc.SourceID, strings.Join(capecs, ","), strings.Join(attacks, ","), sc.Title)
	}
	return b.String()
}

func renderMarkdown(rep model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration & Fuzz Test Scenarios (%d)\n\n", rep.Summary.Total)
	for _, sc := range rep.Scenarios {
		fmt.Fprintf(&b, "## %s (`%s` / `%s`)\n\n", sc.Title, sc.Priority, sc.Category)
		if sc.Mermaid != "" {
			fmt.Fprintf(&b, "```mermaid\n%s\n```\n\n", sc.Mermaid)
		}
		for _, st := range sc.Steps {
			fmt.Fprintf(&b, "%d. **%s** (%s): %s\n", st.Order, st.Title, st.Phase, st.Description)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
