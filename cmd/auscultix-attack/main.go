package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"auscultix-attack/internal/fsx"
	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
	"auscultix-attack/pkg/scenario"
)

const (
	engineName = "auscultix-attack"
	version    = "0.2.5"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the whole command. Exit codes: 0 ok, 1 failure (unreadable input or pack, output not written, or a
// failed -quality-gate), 2 usage error (bad flags, no input, unknown output format).
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "version" {
		fmt.Fprintf(stdout, "%s %s (contract 1)\n", engineName, version)
		return 0
	}

	var (
		sastPath      string
		sbomPath      string
		ifacePath     string
		packDir       string
		rulesDirs     stringSliceFlag
		outSpec       string
		gate          bool
		showVer       bool
		includeDrafts bool
	)

	fs := flag.NewFlagSet(engineName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&sastPath, "sast", "", "path to auscultix-sast JSON report")
	fs.StringVar(&sbomPath, "sbom", "", "path to auscultix-sbom match/scan JSON report")
	fs.StringVar(&ifacePath, "iface", "", "path to auscultix-iface JSON report")
	fs.StringVar(&packDir, "pack", "", "signed attack pack folder (manifest.json with sha256 of each file)")
	fs.Var(&rulesDirs, "rules", "user attack rules/profiles: JSON file or folder (repeatable)")
	fs.StringVar(&outSpec, "o", "json", "output format: json, table, markdown (optional =filepath)")
	fs.BoolVar(&gate, "quality-gate", false, "exit 1 if reachable CRITICAL scenario exists")
	fs.BoolVar(&showVer, "version", false, "print version and exit")
	fs.BoolVar(&includeDrafts, "include-drafts", false, "include probeTemplate, harnessDraft, and fuzz seeds")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if showVer {
		fmt.Fprintf(stdout, "%s %s (contract 1)\n", engineName, version)
		return 0
	}
	if sastPath == "" && sbomPath == "" && ifacePath == "" {
		fmt.Fprintln(stderr, "error: at least one of -sast, -sbom, or -iface is required")
		return 2
	}
	format, outPath := fsx.ParseOutSpec(outSpec)
	switch format {
	case "json", "table", "markdown", "md":
	default:
		fmt.Fprintf(stderr, "error: unsupported output format %q\n", format)
		return 2
	}

	start := time.Now()
	progress := func(pct int, msg string, args ...any) { fsx.ProgressTo(stderr, pct, msg, args...) }
	progress(10, "지식 베이스(CWE-CAPEC-ATT&CK) 로드 중")
	knowledge, err := kb.Load(packDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(rulesDirs) > 0 {
		if err := knowledge.LoadCustomRules(rulesDirs); err != nil {
			fmt.Fprintf(stderr, "error: loading -rules: %v\n", err)
			return 1
		}
	}

	bundle, err := readInputs(sastPath, sbomPath, ifacePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	progress(50, "공격 표면 및 CAPEC/ATT&CK 시나리오 생성 중")
	scenarios, summary := scenario.Build(bundle, knowledge, scenario.BuildOptions{IncludeDrafts: includeDrafts})

	rep := model.Report{
		Tool:        engineName,
		ToolVersion: version,
		Engine:      engineName,
		Version:     version,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		DurationMs:  time.Since(start).Milliseconds(),
		PackVersion: knowledge.PackVersion,
		Summary:     summary,
		Scenarios:   scenarios,
	}

	rendered, err := render(rep, format)
	if err != nil {
		fmt.Fprintf(stderr, "error: serialize output: %v\n", err)
		return 1
	}

	progress(100, "시나리오 생성 완료 (%d건)", len(scenarios))
	if outPath != "" {
		if err := fsx.WriteFileAtomic(outPath, rendered); err != nil {
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return 1
		}
	} else {
		_, _ = stdout.Write(rendered)
	}

	if gate {
		for _, sc := range scenarios {
			if sc.Priority == "CRITICAL" && sc.Reachable {
				return 1
			}
		}
	}
	return 0
}

// readInputs reads the reports given; an empty path is left out.
func readInputs(sastPath, sbomPath, ifacePath string) (scenario.InputBundle, error) {
	var bundle scenario.InputBundle
	if sastPath != "" {
		var r model.SASTReport
		if err := fsx.ReadJSON(sastPath, &r); err != nil {
			return bundle, fmt.Errorf("reading -sast: %w", err)
		}
		bundle.SAST = &r
	}
	if sbomPath != "" {
		var r model.ScanReport
		if err := fsx.ReadJSON(sbomPath, &r); err != nil {
			return bundle, fmt.Errorf("reading -sbom: %w", err)
		}
		bundle.SBOM = &r
	}
	if ifacePath != "" {
		var r model.IfaceReport
		if err := fsx.ReadJSON(ifacePath, &r); err != nil {
			return bundle, fmt.Errorf("reading -iface: %w", err)
		}
		bundle.Iface = &r
	}
	return bundle, nil
}

// render turns the report into the bytes of the output format (checked by run).
func render(rep model.Report, format string) ([]byte, error) {
	switch format {
	case "table":
		return []byte(renderTable(rep)), nil
	case "markdown", "md":
		return []byte(renderMarkdown(rep)), nil
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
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
