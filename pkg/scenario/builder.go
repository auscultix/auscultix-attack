package scenario

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
)

type InputBundle struct {
	SAST  *model.SASTReport
	SBOM  *model.ScanReport
	Iface *model.IfaceReport
}

type BuildOptions struct {
	IncludeDrafts bool
}

func Build(bundle InputBundle, knowledge *kb.KnowledgeBase, opts ...BuildOptions) ([]model.AttackScenario, model.Summary) {
	var opt BuildOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	var ifaces []model.InterfaceItem
	if bundle.Iface != nil {
		ifaces = bundle.Iface.Interfaces
	}

	var scenarios []model.AttackScenario

	if bundle.SAST != nil {
		index := newLinks(ifaces, bundle.SAST.Findings)
		for _, f := range bundle.SAST.Findings {
			if !isSecurity(f, knowledge) || knowledge.Skipped(f.CWE, f.RuleID) {
				continue
			}
			entry := knowledge.Lookup(f.CWE, f.RuleID, "")
			matchedIfaces, linkBasis := index.link(f)
			sc := buildSASTScenario(knowledge, f, entry, matchedIfaces, linkBasis, opt)
			scenarios = append(scenarios, sc)
		}
	}

	if bundle.SBOM != nil {
		scopes := map[string]string{}
		for _, p := range bundle.SBOM.SBOM.Packages {
			scopes[p.ID] = p.Scope
		}
		for _, m := range bundle.SBOM.Matches {
			entry, pickedCWE := knowledge.LookupAny(m.CWE, "", m.VulnID)
			if knowledge.Skipped(pickedCWE, m.VulnID) {
				continue
			}
			matchedIfaces, linkBasis := matchInterfacesForSCA(m, ifaces)
			sc := buildSCAScenario(knowledge, m, scopes[m.PackageID], pickedCWE, entry, matchedIfaces, linkBasis, opt)
			scenarios = append(scenarios, sc)
		}
	}

	// Deterministic sort: highest score first, then source kind, ID, file, line.
	sort.SliceStable(scenarios, func(i, j int) bool {
		if scenarios[i].Score != scenarios[j].Score {
			return scenarios[i].Score > scenarios[j].Score
		}
		if scenarios[i].SourceKind != scenarios[j].SourceKind {
			return scenarios[i].SourceKind < scenarios[j].SourceKind
		}
		if scenarios[i].SourceID != scenarios[j].SourceID {
			return scenarios[i].SourceID < scenarios[j].SourceID
		}
		if scenarios[i].File != scenarios[j].File {
			return scenarios[i].File < scenarios[j].File
		}
		return scenarios[i].Line < scenarios[j].Line
	})

	seen := map[string]int{}
	for i := range scenarios {
		id := scenarios[i].ID
		if seen[id]++; seen[id] > 1 { // two findings of a rule on one line
			scenarios[i].ID = fmt.Sprintf("%s-%d", id, seen[id])
		}
	}

	summary := summarize(scenarios)
	return scenarios, summary
}

// isSecurity leaves out findings about style and length, and bugs that nothing is known about.
func isSecurity(f model.SASTFinding, knowledge *kb.KnowledgeBase) bool {
	switch strings.ToUpper(f.Type) {
	case "CODE_SMELL":
		return false
	case "BUG":
		return knowledge.Knows(f.CWE, f.RuleID)
	}
	return true
}

func containsWordToken(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	idx := 0
	for {
		pos := strings.Index(haystack[idx:], needle)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(needle)
		leftOK := start == 0 || !isIdentByte(haystack[start-1])
		rightOK := end == len(haystack) || !isIdentByte(haystack[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func matchInterfacesForSCA(m model.VulnMatch, ifaces []model.InterfaceItem) ([]model.InterfaceItem, string) {
	var out []model.InterfaceItem
	pkgLow := strings.ToLower(strings.TrimSpace(m.PackageName))
	if pkgLow == "" {
		return nil, "none"
	}
	// A one- or two-character package name ("c", "go", "db", "ws", "io") matches a word in an
	// unrelated interface name by coincidence, inflating reachability and the score. Such short
	// names are too weak a signal to link an interface on name alone.
	if len(pkgLow) < 3 {
		return nil, "none"
	}
	for _, it := range ifaces {
		nameLow := strings.ToLower(it.Name + " " + it.Protocol + " " + strings.Join(it.Subtypes, " "))
		if containsWordToken(nameLow, pkgLow) {
			out = append(out, it)
		}
	}
	if len(out) > 0 {
		return out, "name"
	}
	return nil, "none"
}

func resolveCWEFields(origCWE, kbCWE string) (cwe, mappedFrom string) {
	norm := kb.NormalizeCWE(origCWE)
	if norm == "" {
		return "", kbCWE
	}
	if norm != kbCWE {
		return norm, kbCWE
	}
	return norm, ""
}

func buildSASTScenario(knowledge *kb.KnowledgeBase, f model.SASTFinding, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, linkBasis string, opt BuildOptions) model.AttackScenario {
	env := inferSASTEnvironment(knowledge, f, ifaces, linkBasis == "guess")
	reachable := (len(ifaces) > 0 && linkBasis != "guess") || len(f.TaintPath) > 0
	score := baseSeverityScore(f.Severity)
	if reachable {
		score += 1.5
	}
	if len(f.TaintPath) > 0 {
		score += 1.0
	}
	if strings.EqualFold(f.Confidence, "LOW") {
		score -= 1.0
	}
	score = applyEnvScoreAdjustment(score, env)

	var uids []string
	entryLabel := fmt.Sprintf("%s:%d", f.File, f.Line)
	var route *model.HTTPRoute
	for _, it := range ifaces {
		uids = append(uids, it.UID)
	}
	if len(ifaces) > 0 && linkBasis != "guess" {
		route = routeFor(ifaces[0], f)
		entryLabel = describeInterfaceEntry(ifaces[0], route)
	} else if len(f.TaintPath) > 0 {
		entryLabel = strings.TrimSpace(f.TaintPath[0].Code)
	}

	cweOut, mappedFrom := resolveCWEFields(f.CWE, entry.CWE)
	titleCWE := firstNonEmpty(cweOut, mappedFrom)
	steps := buildSteps(entryLabel, fmt.Sprintf("%s:%d (%s)", f.File, f.Line, f.Function), entry, f.TaintPath, env)

	sc := model.AttackScenario{
		ID:            fmt.Sprintf("SCN-SAST-%s-%s-L%d", sanitizeID(f.RuleID), sanitizeID(filepath.ToSlash(f.File)), f.Line),
		Category:      entry.Category,
		Title:         fmt.Sprintf("[%s] %s (%s:%d)", titleCWE, entry.Name, filepath.Base(f.File), f.Line),
		Priority:      scoreToPriority(score),
		Score:         score,
		SourceKind:    "sast",
		SourceID:      f.RuleID,
		CWE:           cweOut,
		MappedFrom:    mappedFrom,
		File:          f.File,
		Line:          f.Line,
		Function:      f.Function,
		InterfaceUIDs: uids,
		LinkBasis:     linkBasis,
		Reachable:     reachable,
		Environment:   env,
		CAPEC:         entry.CAPEC,
		ATTACK:        entry.ATTACK,
		Steps:         steps,
		Mermaid:       buildMermaid(uids, entryLabel, entry, fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)),
	}

	if entry.Category == "penetration" || entry.Category == "combined" {
		sc.Penetration = buildPenetrationSpec(knowledge, entryLabel, route, entry, ifaces, env, opt)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) || env.Protocol != "" && env.Protocol != "http" && env.Protocol != "https" {
		sc.Fuzz = buildFuzzSpec(knowledge, entry, ifaces, env, opt)
		if sc.Category == "penetration" {
			sc.Category = "combined"
		}
	}
	return sc
}

func buildSCAScenario(knowledge *kb.KnowledgeBase, m model.VulnMatch, scope string, pickedCWE string, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, linkBasis string, opt BuildOptions) model.AttackScenario {
	env := inferSCAEnvironment(knowledge, m, ifaces)
	reachable := len(ifaces) > 0 || strings.EqualFold(m.Reachability, "reachable")
	score := baseSeverityScore(m.Severity)
	if m.CvssScore > score {
		score = m.CvssScore
	}
	if m.IsKEV {
		score += 1.5
	}
	if m.EPSS >= 0.5 {
		score += 1.0
	}
	if reachable {
		score += 0.5
	}
	if scope == "dev" || scope == "test" || scope == "build" {
		score -= 2.0
		env.ContextNotes = append(env.ContextNotes, "Used for "+scope+" only, not part of the product")
	}
	score = applyEnvScoreAdjustment(score, env)

	var uids []string
	var route *model.HTTPRoute
	entryLabel := fmt.Sprintf("component %s@%s", m.PackageName, m.PackageVersion)
	if len(ifaces) > 0 {
		for _, it := range ifaces {
			uids = append(uids, it.UID)
		}
		route = routeFor(ifaces[0], model.SASTFinding{})
		entryLabel = describeInterfaceEntry(ifaces[0], route)
	}

	cweOut, mappedFrom := resolveCWEFields(pickedCWE, entry.CWE)
	steps := buildSteps(entryLabel, fmt.Sprintf("%s@%s (%s)", m.PackageName, m.PackageVersion, m.VulnID), entry, nil, env)

	sc := model.AttackScenario{
		ID:            fmt.Sprintf("SCN-SCA-%s-%s-%s-%s", sanitizeID(m.VulnID), sanitizeID(m.PackageName), sanitizeID(m.PackageVersion), sanitizeID(m.PackageID)),
		Category:      entry.Category,
		Title:         fmt.Sprintf("[%s] %s in %s@%s", m.VulnID, entry.Name, m.PackageName, m.PackageVersion),
		Priority:      scoreToPriority(score),
		Score:         score,
		SourceKind:    "sca",
		SourceID:      m.VulnID,
		CWE:           cweOut,
		MappedFrom:    mappedFrom,
		InterfaceUIDs: uids,
		LinkBasis:     linkBasis,
		Reachable:     reachable,
		Environment:   env,
		CAPEC:         entry.CAPEC,
		ATTACK:        entry.ATTACK,
		Steps:         steps,
		Mermaid:       buildMermaid(uids, entryLabel, entry, m.PackageName+"@"+m.PackageVersion),
	}

	if entry.Category == "penetration" || entry.Category == "combined" {
		sc.Penetration = buildPenetrationSpec(knowledge, entryLabel, route, entry, ifaces, env, opt)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) {
		sc.Fuzz = buildFuzzSpec(knowledge, entry, ifaces, env, opt)
	}
	return sc
}

func buildSteps(entryLabel, targetLabel string, entry kb.KnowledgeEntry, taintPath []model.TaintStep, env *model.EnvironmentContext) []model.ScenarioStep {
	// capecID stays empty when there is no CAPEC, so a CWE id is never written into the capecId slot;
	// the displayed label falls back to the CWE, which its "CWE-" prefix marks for what it is.
	capecID := ""
	capecStr := entry.CWE
	if len(entry.CAPEC) > 0 {
		capecID = entry.CAPEC[0].ID
		capecStr = entry.CAPEC[0].ID + " " + entry.CAPEC[0].Name
	}
	attackID := ""
	attackStr := ""
	if len(entry.ATTACK) > 0 {
		attackID = entry.ATTACK[0].TechniqueID
		attackStr = entry.ATTACK[0].TechniqueID + " (" + entry.ATTACK[0].Tactic + ")"
	}
	probe := "Boundary & syntax verification probe"
	if len(entry.ProbeVectors) > 0 {
		probe = entry.ProbeVectors[0]
	}
	oracle := "Observe unexpected error, crash, or differential behavior"
	if len(entry.ExpectedOracles) > 0 {
		oracle = entry.ExpectedOracles[0]
	}

	reconDesc := "Enumerate reachable interface and input parameters"
	if env != nil && len(env.ContextNotes) > 0 {
		reconDesc += " (" + strings.Join(env.ContextNotes, "; ") + ")"
	}
	steps := []model.ScenarioStep{
		{
			Order:       1,
			Phase:       "recon",
			StepKey:     "identify_surface",
			Title:       "Identify Exposed Attack Surface",
			Description: reconDesc,
			Target:      entryLabel,
			Data:        map[string]any{"target": entryLabel},
		},
		{
			Order:       2,
			Phase:       "entry",
			StepKey:     "trace_to_sink",
			Title:       "Trace Input to Weak Sink",
			Description: buildTraceDesc(taintPath, targetLabel),
			Target:      targetLabel,
			Data:        map[string]any{"target": targetLabel, "taintSteps": len(taintPath)},
		},
		{
			Order:       3,
			Phase:       "delivery",
			StepKey:     "deliver_probe",
			Title:       "Deliver Verification Probe (" + capecStr + ")",
			Description: probe,
			Target:      entryLabel,
			Data:        map[string]any{"capecId": capecID, "cwe": entry.CWE, "target": entryLabel, "probe": probe},
		},
		{
			Order:       4,
			Phase:       "trigger",
			StepKey:     "trigger_weakness",
			Title:       "Trigger Weakness / ATT&CK " + attackStr,
			Description: fmt.Sprintf("Exercise %s precondition against %s", entry.Name, targetLabel),
			Target:      targetLabel,
			Data:        map[string]any{"cwe": entry.CWE, "attackId": attackID, "target": targetLabel},
		},
		{
			Order:       5,
			Phase:       "oracle",
			StepKey:     "evaluate_oracle",
			Title:       "Evaluate Verification Oracle",
			Description: oracle,
			Oracle:      oracle,
			Data:        map[string]any{"oracle": oracle},
		},
	}
	return steps
}

func buildTraceDesc(taintPath []model.TaintStep, targetLabel string) string {
	if len(taintPath) == 0 {
		return "Static pattern / dependency matched at " + targetLabel
	}
	return fmt.Sprintf("Taint path (%d steps) from %s to %s", len(taintPath), strings.TrimSpace(taintPath[0].Code), targetLabel)
}

func buildPenetrationSpec(knowledge *kb.KnowledgeBase, entryLabel string, route *model.HTTPRoute, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext, opt BuildOptions) *model.PenetrationSpec {
	var preconds []string
	for _, c := range entry.CAPEC {
		preconds = append(preconds, c.Preconditions...)
	}
	if env != nil && env.AuthRequired != nil && *env.AuthRequired {
		preconds = append(preconds, "Valid authenticated session/token required before reaching endpoint")
	}
	for _, it := range ifaces {
		if it.TLS != nil && !*it.TLS {
			preconds = append(preconds, fmt.Sprintf("Interface %s has TLS disabled", it.UID))
		}
	}
	template := ""
	var tools []model.ToolPlaybook
	if opt.IncludeDrafts {
		// Tool playbooks carry concrete shell commands (Methods[].Command), the one active-command
		// surface the draft gate exists for; keep them behind -include-drafts like the probe template.
		template = envTailoredProbeTemplate(knowledge, entryLabel, route, entry, env)
		tools = buildToolPlaybooks(knowledge, entry, ifaces, env)
	}
	return &model.PenetrationSpec{
		EntryPoint:      entryLabel,
		Preconditions:   preconds,
		ProbeVectors:    entry.ProbeVectors,
		ExpectedOracles: entry.ExpectedOracles,
		ProbeTemplate:   template,
		Tools:           tools,
	}
}

func buildFuzzSpec(knowledge *kb.KnowledgeBase, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext, opt BuildOptions) *model.FuzzSpec {
	surface, mutators, seeds, oracles, harness := envTailoredFuzz(knowledge, entry, env)
	proto := ""
	if env != nil {
		proto = env.Protocol
	}

	for _, it := range ifaces {
		if it.Protocol != "" && proto == "" {
			proto = it.Protocol
		}
		if it.Spec != nil && it.Spec.Frame != nil {
			surface = "binary-frame"
			fr := it.Spec.Frame
			if len(fr.Sync) > 0 {
				mutators = append(mutators, "preserve-sync("+fr.Sync[0]+")")
			}
			if len(fr.Lengths) > 0 {
				mutators = append(mutators, "length-field-mismatch")
			}
			if len(fr.Checksum) > 0 {
				mutators = append(mutators, "recalculate-checksum("+fr.Checksum[0]+")")
			}
		}
	}
	if len(mutators) == 0 {
		mutators = []string{"boundary-lengths", "bit-flip", "special-chars"}
	}
	if len(oracles) == 0 {
		oracles = []string{"process crash / SIGSEGV", "HTTP 500 / unhandled exception", "latency > 2s"}
	}
	if !opt.IncludeDrafts {
		seeds = nil
		harness = ""
	}

	return &model.FuzzSpec{
		TargetSurface: surface,
		Protocol:      proto,
		Mutators:      mutators,
		Seeds:         seeds,
		Oracles:       oracles,
		HarnessDraft:  harness,
	}
}

func buildMermaid(uids []string, entryLabel string, entry kb.KnowledgeEntry, target string) string {
	srcNode := entryLabel
	if len(uids) > 0 {
		srcNode = uids[0] + ": " + entryLabel
	}
	capecNode := entry.CWE
	if len(entry.CAPEC) > 0 {
		capecNode = entry.CAPEC[0].ID + " " + entry.CAPEC[0].Name
	}
	attNode := "ATT&CK"
	if len(entry.ATTACK) > 0 {
		attNode = entry.ATTACK[0].TechniqueID + " " + entry.ATTACK[0].TechniqueName
	}
	oracleNode := firstOrDefault(entry.ExpectedOracles, "Verification Oracle")
	return fmt.Sprintf("flowchart LR\n  E[\"%s\"] --> V[\"%s\"]\n  V --> C[\"%s\"]\n  C --> A[\"%s\"]\n  A --> O[\"%s\"]",
		escMermaid(srcNode), escMermaid(target), escMermaid(capecNode), escMermaid(attNode), escMermaid(oracleNode))
}

func escMermaid(s string) string {
	s = strings.ReplaceAll(s, `"`, `'`)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:61]) + "..."
	}
	return s
}

func describeInterfaceEntry(it model.InterfaceItem, r *model.HTTPRoute) string {
	if r != nil {
		return strings.TrimSpace(strings.ToUpper(r.Method) + " " + r.Path)
	}
	if it.Spec != nil && it.Spec.Frame != nil {
		return fmt.Sprintf("%s frame (%s)", firstNonEmpty(it.Protocol, it.Kind), it.Name)
	}
	return fmt.Sprintf("%s (%s)", it.Name, it.Kind)
}

func hasFrameInterface(ifaces []model.InterfaceItem) bool {
	for _, it := range ifaces {
		if it.Spec != nil && it.Spec.Frame != nil {
			return true
		}
	}
	return false
}

func baseSeverityScore(sev string) float64 {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 8.5
	case "HIGH":
		return 7.0
	case "MEDIUM":
		return 5.0
	case "LOW":
		return 2.5
	default:
		return 1.5
	}
}

func scoreToPriority(score float64) string {
	switch {
	case score >= 8.5:
		return "CRITICAL"
	case score >= 6.5:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstOrDefault(list []string, def string) string {
	if len(list) > 0 && list[0] != "" {
		return list[0]
	}
	return def
}

func summarize(scenarios []model.AttackScenario) model.Summary {
	sum := model.Summary{
		Total:      len(scenarios),
		ByCategory: map[string]int{},
		ByTactic:   map[string]int{},
	}
	capecSeen := map[string]bool{}
	attackSeen := map[string]bool{}
	for _, sc := range scenarios {
		switch sc.Priority {
		case "CRITICAL":
			sum.Critical++
		case "HIGH":
			sum.High++
		case "MEDIUM":
			sum.Medium++
		case "LOW":
			sum.Low++
		}
		if sc.Reachable {
			sum.Reachable++
		}
		sum.ByCategory[sc.Category]++
		for _, c := range sc.CAPEC {
			capecSeen[c.ID] = true
		}
		for _, a := range sc.ATTACK {
			attackSeen[a.TechniqueID] = true
			if a.Tactic != "" {
				sum.ByTactic[a.Tactic]++
			}
		}
	}
	sum.CAPECCount = len(capecSeen)
	sum.ATTACKCount = len(attackSeen)
	return sum
}
