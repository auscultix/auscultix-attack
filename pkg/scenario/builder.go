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
		for _, f := range bundle.SAST.Findings {
			if isNonSecuritySmell(f) {
				continue
			}
			entry := knowledge.Lookup(f.CWE, f.RuleID, "")
			matchedIfaces, linkBasis := matchInterfacesForSAST(f, ifaces)
			sc := buildSASTScenario(f, entry, matchedIfaces, linkBasis, opt)
			scenarios = append(scenarios, sc)
		}
	}

	if bundle.SBOM != nil {
		for _, m := range bundle.SBOM.Matches {
			entry, pickedCWE := knowledge.LookupAny(m.CWE, "", m.VulnID)
			matchedIfaces, linkBasis := matchInterfacesForSCA(m, ifaces)
			sc := buildSCAScenario(m, pickedCWE, entry, matchedIfaces, linkBasis, opt)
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

func ifacePaths(it model.InterfaceItem) []string {
	var out []string
	if it.File != "" {
		out = append(out, it.File)
	}
	if it.Path != "" {
		out = append(out, it.Path)
	}
	out = append(out, it.Paths...)
	return out
}

func matchInterfacesForSAST(f model.SASTFinding, ifaces []model.InterfaceItem) ([]model.InterfaceItem, string) {
	var sameFileMatches, dataflowMatches, guessMatches []model.InterfaceItem
	fSlash := filepath.ToSlash(strings.ToLower(f.File))
	for _, it := range ifaces {
		matchedFile := false
		for _, p := range ifacePaths(it) {
			iFile := filepath.ToSlash(strings.ToLower(p))
			if iFile != "" && (iFile == fSlash || strings.HasSuffix(fSlash, "/"+iFile) || strings.HasSuffix(iFile, "/"+fSlash)) {
				matchedFile = true
				break
			}
		}
		if matchedFile {
			sameFileMatches = append(sameFileMatches, it)
			continue
		}
		if ifaceFlowsMatchSAST(f, fSlash, it) {
			dataflowMatches = append(dataflowMatches, it)
			continue
		}
		isServer := strings.Contains(strings.ToLower(it.Kind), "server") || strings.Contains(it.Direction, "수신") || strings.Contains(it.Direction, "서버")
		hasRoutes := it.Spec != nil && it.Spec.HTTP != nil && len(it.Spec.HTTP.Routes) > 0
		hasFrame := it.Spec != nil && it.Spec.Frame != nil
		taintFromReq := len(f.TaintPath) > 0 && (strings.Contains(f.TaintPath[0].Code, "req.") || strings.Contains(f.TaintPath[0].Code, "request.") || strings.Contains(f.TaintPath[0].Code, "getParameter"))
		if hasRoutes && taintFromReq && isServer {
			dataflowMatches = append(dataflowMatches, it)
		} else if hasFrame && (f.Language == "c" || f.Language == "cpp") {
			// B-67: C/C++ frame interface is only `dataflow` if taintPath source comes from that interface's file; otherwise `guess`.
			srcInIfaceFile := false
			if len(f.TaintPath) > 0 {
				srcCode := strings.ToLower(f.TaintPath[0].Code)
				for _, p := range ifacePaths(it) {
					base := strings.ToLower(filepath.Base(filepath.ToSlash(p)))
					if base != "" && strings.Contains(srcCode, base) {
						srcInIfaceFile = true
						break
					}
				}
			}
			if srcInIfaceFile {
				dataflowMatches = append(dataflowMatches, it)
			} else {
				guessMatches = append(guessMatches, it)
			}
		}
	}
	if len(sameFileMatches) > 0 {
		return sameFileMatches, "same-file"
	}
	if len(dataflowMatches) > 0 {
		return dataflowMatches, "dataflow"
	}
	if len(guessMatches) > 0 {
		return guessMatches, "guess"
	}
	return nil, "none"
}

func flowLocMatchesFile(loc, fSlash string) bool {
	if loc == "" {
		return false
	}
	// loc is typically "path/to/file.java:50"
	filePart := loc
	if idx := strings.LastIndexByte(loc, ':'); idx > 0 {
		filePart = loc[:idx]
	}
	lSlash := filepath.ToSlash(strings.ToLower(filePart))
	return lSlash != "" && (lSlash == fSlash || strings.HasSuffix(fSlash, "/"+lSlash) || strings.HasSuffix(lSlash, "/"+fSlash))
}

func ifaceFlowsMatchSAST(f model.SASTFinding, fSlash string, it model.InterfaceItem) bool {
	for _, fl := range it.Flows {
		if flowLocMatchesFile(fl.Loc, fSlash) {
			return true
		}
		for _, v := range fl.Values {
			for _, hop := range v.Chain {
				if flowLocMatchesFile(hop.Loc, fSlash) {
					return true
				}
			}
		}
	}
	return false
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

func buildSASTScenario(f model.SASTFinding, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, linkBasis string, opt BuildOptions) model.AttackScenario {
	env := inferSASTEnvironment(f, ifaces)
	reachable := (len(ifaces) > 0 && linkBasis != "guess") || len(f.TaintPath) > 0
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
		sc.Penetration = buildPenetrationSpec(entryLabel, entry, ifaces, env, opt)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) || env.Protocol != "" && env.Protocol != "http" && env.Protocol != "https" {
		sc.Fuzz = buildFuzzSpec(entry, ifaces, env, opt)
		if sc.Category == "penetration" {
			sc.Category = "combined"
		}
	}
	return sc
}

func buildSCAScenario(m model.VulnMatch, pickedCWE string, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, linkBasis string, opt BuildOptions) model.AttackScenario {
	env := inferSCAEnvironment(m, ifaces)
	reachable := len(ifaces) > 0 && linkBasis != "guess"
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
		sc.Penetration = buildPenetrationSpec(entryLabel, entry, ifaces, env, opt)
	}
	if entry.Category == "fuzz" || entry.Category == "combined" || hasFrameInterface(ifaces) {
		sc.Fuzz = buildFuzzSpec(entry, ifaces, env, opt)
	}
	return sc
}

func buildSteps(entryLabel, targetLabel string, entry kb.KnowledgeEntry, taintPath []model.TaintStep, env *model.EnvironmentContext) []model.ScenarioStep {
	capecID := entry.CWE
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
			Data:        map[string]any{"capecId": capecID, "target": entryLabel, "probe": probe},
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

func buildPenetrationSpec(entryLabel string, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext, opt BuildOptions) *model.PenetrationSpec {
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
	template := ""
	if opt.IncludeDrafts {
		template = envTailoredProbeTemplate(entryLabel, entry, ifaces, env)
	}
	return &model.PenetrationSpec{
		EntryPoint:      entryLabel,
		Preconditions:   preconds,
		ProbeVectors:    entry.ProbeVectors,
		ExpectedOracles: entry.ExpectedOracles,
		ProbeTemplate:   template,
		Tools:           buildToolPlaybooks(entry, ifaces, env),
	}
}

func buildFuzzSpec(entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext, opt BuildOptions) *model.FuzzSpec {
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
