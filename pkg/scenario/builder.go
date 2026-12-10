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

func Build(bundle InputBundle, knowledge *kb.KnowledgeBase) ([]model.AttackScenario, model.Summary) {
	var ifaces []model.InterfaceItem
	if bundle.Iface != nil {
		ifaces = bundle.Iface.Interfaces
	}

	var scenarios []model.AttackScenario

	if bundle.SAST != nil {
		for _, f := range bundle.SAST.Findings {
			if isNonSecuritySmell(f) {
				continue
			}
			entry := knowledge.Lookup(f.CWE, f.RuleID, "")
			matchedIfaces := matchInterfacesForSAST(f, ifaces)
			sc := buildSASTScenario(f, entry, matchedIfaces)
			scenarios = append(scenarios, sc)
		}
	}

	if bundle.SBOM != nil {
		for _, m := range bundle.SBOM.Matches {
			entry := knowledge.Lookup(m.CWE, "", m.VulnID)
			matchedIfaces := matchInterfacesForSCA(m, ifaces)
			sc := buildSCAScenario(m, entry, matchedIfaces)
			scenarios = append(scenarios, sc)
		}
	}

	// Deterministic sort: highest score first, then source kind, ID, file, line.
	sort.Slice(scenarios, func(i, j int) bool {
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

	summary := summarize(scenarios)
	return scenarios, summary
}

func isNonSecuritySmell(f model.SASTFinding) bool {
	if strings.EqualFold(f.Type, "CODE_SMELL") && f.CWE == "" {
		return true
	}
	switch f.RuleID {
	case "sonar-long-function", "sonar-high-complexity", "sonar-dead-code", "sonar-duplication":
		return true
	}
	return false
}

func matchInterfacesForSAST(f model.SASTFinding, ifaces []model.InterfaceItem) []model.InterfaceItem {
	var exactFileMatches, fallback []model.InterfaceItem
	fSlash := filepath.ToSlash(strings.ToLower(f.File))
	for _, it := range ifaces {
		iFile := filepath.ToSlash(strings.ToLower(it.File))
		sameFile := iFile != "" && (iFile == fSlash || strings.HasSuffix(fSlash, "/"+iFile) || strings.HasSuffix(iFile, "/"+fSlash))
		if sameFile {
			exactFileMatches = append(exactFileMatches, it)
			continue
		}
		isServer := strings.Contains(strings.ToLower(it.Kind), "server") || strings.Contains(it.Direction, "수신") || strings.Contains(it.Direction, "서버")
		hasRoutes := it.Spec != nil && it.Spec.HTTP != nil && len(it.Spec.HTTP.Routes) > 0
		hasFrame := it.Spec != nil && it.Spec.Frame != nil
		taintFromReq := len(f.TaintPath) > 0 && (strings.Contains(f.TaintPath[0].Code, "req.") || strings.Contains(f.TaintPath[0].Code, "request.") || strings.Contains(f.TaintPath[0].Code, "getParameter"))
		if (hasRoutes && taintFromReq && isServer) || (hasFrame && (f.Language == "c" || f.Language == "cpp")) {
			fallback = append(fallback, it)
		}
	}
	if len(exactFileMatches) > 0 {
		return exactFileMatches
	}
	return fallback
}

func matchInterfacesForSCA(m model.VulnMatch, ifaces []model.InterfaceItem) []model.InterfaceItem {
	var out []model.InterfaceItem
	pkgLow := strings.ToLower(m.PackageName)
	for _, it := range ifaces {
		isServer := strings.Contains(strings.ToLower(it.Kind), "server") || strings.Contains(it.Direction, "수신") || strings.Contains(it.Direction, "서버")
		nameLow := strings.ToLower(it.Name + " " + it.Protocol)
		if isServer || (pkgLow != "" && strings.Contains(nameLow, pkgLow)) {
			out = append(out, it)
		}
	}
	return out
}

func buildSASTScenario(f model.SASTFinding, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem) model.AttackScenario {
	env := inferSASTEnvironment(f, ifaces)
	reachable := len(ifaces) > 0 || len(f.TaintPath) > 0
	score := baseSeverityScore(f.Severity)
	if reachable {
		score += 1.5
	}
	if len(f.TaintPath) > 0 {
		score += 1.0
	}
	score = applyEnvScoreAdjustment(score, env)

	var uids []string
	entryLabel := fmt.Sprintf("%s:%d", f.File, f.Line)
	if len(ifaces) > 0 {
		for _, it := range ifaces {
			uids = append(uids, it.UID)
		}
		entryLabel = describeInterfaceEntry(ifaces[0])
	} else if len(f.TaintPath) > 0 {
		entryLabel = strings.TrimSpace(f.TaintPath[0].Code)
	}

	steps := buildSteps(entryLabel, fmt.Sprintf("%s:%d (%s)", f.File, f.Line, f.Function), entry, f.TaintPath, env)

	sc := model.AttackScenario{
		ID:            fmt.Sprintf("SCN-SAST-%s-%s-%d", sanitizeID(f.RuleID), sanitizeID(filepath.Base(f.File)), f.Line),
		Category:      entry.Category,
		Title:         fmt.Sprintf("[%s] %s (%s:%d)", entry.CWE, entry.Name, filepath.Base(f.File), f.Line),
		Priority:      scoreToPriority(score),
		Score:         score,
		SourceKind:    "sast",
		SourceID:      f.RuleID,
		CWE:           entry.CWE,
		File:          f.File,
		Line:          f.Line,
		Function:      f.Function,
		InterfaceUIDs: uids,
		Reachable:     reachable,
		Environment:   env,
		CAPEC:         entry.CAPEC,
		ATTACK:        entry.ATTACK,
		Steps:         steps,
		Mermaid:       buildMermaid(uids, entryLabel, entry, fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)),
	}

	if entry.Category == "penetration" || entry.Category == "combined" {
		sc.Penetration = buildPenetrationSpec(entryLabel, entry, ifaces, env)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) || env.Protocol != "" && env.Protocol != "http" && env.Protocol != "https" {
		sc.Fuzz = buildFuzzSpec(entry, ifaces, env)
		if sc.Category == "penetration" {
			sc.Category = "combined"
		}
	}
	return sc
}

func buildSCAScenario(m model.VulnMatch, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem) model.AttackScenario {
	env := inferSCAEnvironment(m, ifaces)
	reachable := len(ifaces) > 0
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
	score = applyEnvScoreAdjustment(score, env)

	var uids []string
	entryLabel := fmt.Sprintf("component %s@%s", m.PackageName, m.PackageVersion)
	if len(ifaces) > 0 {
		for _, it := range ifaces {
			uids = append(uids, it.UID)
		}
		entryLabel = describeInterfaceEntry(ifaces[0])
	}

	steps := buildSteps(entryLabel, fmt.Sprintf("%s@%s (%s)", m.PackageName, m.PackageVersion, m.VulnID), entry, nil, env)

	sc := model.AttackScenario{
		ID:            fmt.Sprintf("SCN-SCA-%s-%s", sanitizeID(m.VulnID), sanitizeID(m.PackageName)),
		Category:      entry.Category,
		Title:         fmt.Sprintf("[%s] %s in %s@%s", m.VulnID, entry.Name, m.PackageName, m.PackageVersion),
		Priority:      scoreToPriority(score),
		Score:         score,
		SourceKind:    "sca",
		SourceID:      m.VulnID,
		CWE:           entry.CWE,
		InterfaceUIDs: uids,
		Reachable:     reachable,
		Environment:   env,
		CAPEC:         entry.CAPEC,
		ATTACK:        entry.ATTACK,
		Steps:         steps,
		Mermaid:       buildMermaid(uids, entryLabel, entry, m.PackageName+"@"+m.PackageVersion),
	}

	if entry.Category == "penetration" || entry.Category == "combined" {
		sc.Penetration = buildPenetrationSpec(entryLabel, entry, ifaces, env)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) {
		sc.Fuzz = buildFuzzSpec(entry, ifaces, env)
	}
	return sc
}

func buildSteps(entryLabel, targetLabel string, entry kb.KnowledgeEntry, taintPath []model.TaintStep, env *model.EnvironmentContext) []model.ScenarioStep {
	capecStr := entry.CWE
	if len(entry.CAPEC) > 0 {
		capecStr = entry.CAPEC[0].ID + " " + entry.CAPEC[0].Name
	}
	attackStr := ""
	if len(entry.ATTACK) > 0 {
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
			Title:       "Identify Exposed Attack Surface",
			Description: reconDesc,
			Target:      entryLabel,
		},
		{
			Order:       2,
			Phase:       "entry",
			Title:       "Trace Input to Weak Sink",
			Description: buildTraceDesc(taintPath, targetLabel),
			Target:      targetLabel,
		},
		{
			Order:       3,
			Phase:       "delivery",
			Title:       "Deliver Verification Probe (" + capecStr + ")",
			Description: probe,
			Target:      entryLabel,
		},
		{
			Order:       4,
			Phase:       "trigger",
			Title:       "Trigger Weakness / ATT&CK " + attackStr,
			Description: fmt.Sprintf("Exercise %s precondition against %s", entry.Name, targetLabel),
			Target:      targetLabel,
		},
		{
			Order:       5,
			Phase:       "oracle",
			Title:       "Evaluate Verification Oracle",
			Description: oracle,
			Oracle:      oracle,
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

func buildPenetrationSpec(entryLabel string, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) *model.PenetrationSpec {
	var preconds []string
	for _, c := range entry.CAPEC {
		preconds = append(preconds, c.Preconditions...)
	}
	if env != nil && env.AuthRequired != nil && *env.AuthRequired {
		preconds = append(preconds, "Valid authenticated session/token required before reaching endpoint")
	}
	for _, it := range ifaces {
		if !it.TLS && (strings.Contains(strings.ToLower(it.Kind), "http") || strings.Contains(strings.ToLower(it.Kind), "socket") || it.Protocol != "") {
			preconds = append(preconds, fmt.Sprintf("Interface %s has TLS disabled", it.UID))
		}
	}
	template := envTailoredProbeTemplate(entryLabel, entry, ifaces, env)
	return &model.PenetrationSpec{
		EntryPoint:      entryLabel,
		Preconditions:   preconds,
		ProbeVectors:    entry.ProbeVectors,
		ExpectedOracles: entry.ExpectedOracles,
		ProbeTemplate:   template,
	}
}

func buildFuzzSpec(entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) *model.FuzzSpec {
	surface, mutators, seeds, oracles, harness := envTailoredFuzz(entry, ifaces, env)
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
			if fr.Sync != "" {
				mutators = append(mutators, "preserve-sync("+fr.Sync+")")
			}
			if len(fr.Lengths) > 0 {
				mutators = append(mutators, "length-field-mismatch")
			}
			if fr.Checksum != "" {
				mutators = append(mutators, "recalculate-checksum("+fr.Checksum+")")
			}
		}
	}
	if len(mutators) == 0 {
		mutators = []string{"boundary-lengths", "bit-flip", "special-chars"}
	}
	if len(seeds) == 0 {
		seeds = []string{"", "test", "AAAA"}
	}
	if len(oracles) == 0 {
		oracles = []string{"process crash / SIGSEGV", "HTTP 500 / unhandled exception", "latency > 2s"}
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
	if len(s) > 64 {
		s = s[:61] + "..."
	}
	return s
}

func describeInterfaceEntry(it model.InterfaceItem) string {
	if it.Spec != nil && it.Spec.HTTP != nil && len(it.Spec.HTTP.Routes) > 0 {
		r := it.Spec.HTTP.Routes[0]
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
