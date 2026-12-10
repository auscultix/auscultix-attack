package kb

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"auscultix-attack/pkg/model"
)

type KnowledgeEntry struct {
	CWE             string               `json:"cwe"`
	RuleIDs         []string             `json:"ruleIds,omitempty"`
	Name            string               `json:"name"`
	Category        string               `json:"category"` // penetration | fuzz | combined
	CAPEC           []model.CAPECRef     `json:"capec"`
	ATTACK          []model.ATTACKRef    `json:"attack"`
	ProbeVectors    []string             `json:"probeVectors"`
	ExpectedOracles []string             `json:"expectedOracles"`
	Tools           []model.ToolPlaybook `json:"tools,omitempty"`
	FuzzSurface     string               `json:"fuzzSurface,omitempty"`
	FuzzMutators    []string             `json:"fuzzMutators,omitempty"`
	FuzzSeeds       []string             `json:"fuzzSeeds,omitempty"`
	FuzzOracles     []string             `json:"fuzzOracles,omitempty"`
}

type ProtocolProfileRule struct {
	Name          string               `json:"name"`
	MatchKeywords []string             `json:"matchKeywords"`
	FuzzSurface   string               `json:"fuzzSurface"`
	Mutators      []string             `json:"mutators,omitempty"`
	Seeds         []string             `json:"seeds,omitempty"`
	ProbeSnippet  string               `json:"probeSnippet,omitempty"`
	Tools         []model.ToolPlaybook `json:"tools,omitempty"`
}

type CustomRulesBundle struct {
	Format   string                `json:"format"`
	Rules    []KnowledgeEntry      `json:"rules,omitempty"`
	Profiles []ProtocolProfileRule `json:"profiles,omitempty"`
}

type PackManifest struct {
	Kind    string            `json:"kind"`
	Schema  int               `json:"schema"`
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

type KnowledgeBase struct {
	Entries       map[string]KnowledgeEntry
	RuleOverrides map[string]KnowledgeEntry
	PackVersion   string
}

func Load(packDir string) (*KnowledgeBase, error) {
	kb := &KnowledgeBase{
		Entries:       builtinEntries(),
		RuleOverrides: map[string]KnowledgeEntry{},
	}
	if packDir == "" {
		return kb, nil
	}
	manPath := filepath.Join(packDir, "manifest.json")
	raw, err := os.ReadFile(manPath)
	if err != nil {
		return nil, fmt.Errorf("pack manifest read failed: %w", err)
	}
	var man PackManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return nil, fmt.Errorf("invalid pack manifest: %w", err)
	}
	if man.Schema != 1 {
		return nil, fmt.Errorf("unsupported pack schema version: %d", man.Schema)
	}
	for rel, wantHash := range man.Files {
		fp := filepath.Join(packDir, filepath.FromSlash(rel))
		data, err := os.ReadFile(fp)
		if err != nil {
			return nil, fmt.Errorf("pack file read failed (%s): %w", rel, err)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), wantHash) {
			return nil, fmt.Errorf("pack file sha256 mismatch: %s", rel)
		}
		if strings.HasSuffix(strings.ToLower(rel), ".json") {
			if _, err := kb.applyJSONRules(data); err != nil {
				return nil, fmt.Errorf("pack rules parse failed (%s): %w", rel, err)
			}
		}
	}
	kb.PackVersion = man.Version
	return kb, nil
}

func (kb *KnowledgeBase) applyJSONRules(data []byte) ([]ProtocolProfileRule, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	var profiles []ProtocolProfileRule
	var entries []KnowledgeEntry
	if strings.HasPrefix(trimmed, "{") {
		var bundle CustomRulesBundle
		if err := json.Unmarshal(data, &bundle); err != nil {
			return nil, err
		}
		if bundle.Format != "" && bundle.Format != "auscultix-attack/1" {
			return nil, fmt.Errorf("unsupported attack rules format %q (expected auscultix-attack/1)", bundle.Format)
		}
		entries = bundle.Rules
		profiles = bundle.Profiles
	} else {
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, err
		}
	}
	for _, e := range entries {
		if e.CWE != "" {
			kb.Entries[NormalizeCWE(e.CWE)] = e
		}
		for _, rid := range e.RuleIDs {
			key := strings.ToLower(strings.TrimSpace(rid))
			if key != "" {
				kb.RuleOverrides[key] = e
			}
		}
	}
	return profiles, nil
}

// LoadCustomRules loads one or more custom JSON rule files or directories into kb and returns any custom protocol profiles.
func (kb *KnowledgeBase) LoadCustomRules(paths []string) ([]ProtocolProfileRule, error) {
	var allProfiles []ProtocolProfileRule
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("custom rules path %s: %w", p, err)
		}
		if !info.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("read custom rules %s: %w", p, err)
			}
			profs, err := kb.applyJSONRules(data)
			if err != nil {
				return nil, fmt.Errorf("parse custom rules %s: %w", p, err)
			}
			allProfiles = append(allProfiles, profs...)
			continue
		}
		err = filepath.WalkDir(p, func(fp string, d os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
				return nil
			}
			data, rerr := os.ReadFile(fp)
			if rerr != nil {
				return rerr
			}
			profs, perr := kb.applyJSONRules(data)
			if perr != nil {
				return fmt.Errorf("%s: %w", fp, perr)
			}
			allProfiles = append(allProfiles, profs...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return allProfiles, nil
}

// LookupAny picks the first CWE present directly in the KB; if none match, falls back via Lookup.
func (kb *KnowledgeBase) LookupAny(cwes []string, ruleID, vulnID string) (KnowledgeEntry, string) {
	if rid := strings.ToLower(strings.TrimSpace(ruleID)); rid != "" {
		if e, ok := kb.RuleOverrides[rid]; ok {
			return e, NormalizeCWE(e.CWE)
		}
	}
	for _, raw := range cwes {
		norm := NormalizeCWE(raw)
		if norm != "" {
			if e, ok := kb.Entries[norm]; ok {
				return e, norm
			}
		}
	}
	first := ""
	if len(cwes) > 0 {
		first = NormalizeCWE(cwes[0])
	}
	return kb.Lookup(first, ruleID, vulnID), first
}

func (kb *KnowledgeBase) Lookup(cwe, ruleID, vulnID string) KnowledgeEntry {
	if rid := strings.ToLower(strings.TrimSpace(ruleID)); rid != "" {
		if e, ok := kb.RuleOverrides[rid]; ok {
			return e
		}
	}
	norm := NormalizeCWE(cwe)
	if norm != "" {
		if e, ok := kb.Entries[norm]; ok {
			return e
		}
	}
	if strings.HasPrefix(strings.ToUpper(vulnID), "MAL-") {
		return kb.Entries["CWE-506"]
	}
	low := strings.ToLower(ruleID)
	switch {
	case strings.Contains(low, "sqli"):
		return kb.Entries["CWE-89"]
	case strings.Contains(low, "cmd"):
		return kb.Entries["CWE-78"]
	case strings.Contains(low, "xss"):
		return kb.Entries["CWE-79"]
	case strings.Contains(low, "path"):
		return kb.Entries["CWE-22"]
	case strings.Contains(low, "ssrf"):
		return kb.Entries["CWE-918"]
	case strings.Contains(low, "deserial"):
		return kb.Entries["CWE-502"]
	case strings.Contains(low, "xxe"):
		return kb.Entries["CWE-611"]
	case strings.Contains(low, "redirect"):
		return kb.Entries["CWE-601"]
	case strings.Contains(low, "secret") || strings.Contains(low, "credential") || strings.Contains(low, "password"):
		return kb.Entries["CWE-798"]
	case strings.Contains(low, "trust") || strings.Contains(low, "ssl") || strings.Contains(low, "hostname"):
		return kb.Entries["CWE-295"]
	}
	return kb.Entries["CWE-20"]
}

func NormalizeCWE(cwe string) string {
	s := strings.ToUpper(strings.TrimSpace(cwe))
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, " ,;("); idx > 0 {
		s = s[:idx]
	}
	if !strings.HasPrefix(s, "CWE-") {
		s = "CWE-" + s
	}
	return s
}

func builtinEntries() map[string]KnowledgeEntry {
	list := []KnowledgeEntry{
		{
			CWE: "CWE-89", Name: "SQL Injection", Category: "combined",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-66", Name: "SQL Injection", Abstraction: "Standard",
				Preconditions: []string{"User-controlled input concatenated into SQL query without parameterization"},
				Mitigations:   []string{"Use prepared statements / parameterized queries"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1190/"},
			},
			ProbeVectors:    []string{"Quote/syntax balance check (single-quote parity)", "Boolean tautology condition contrast", "Parameter-binding vs concatenation differential"},
			ExpectedOracles: []string{"SQL syntax error in HTTP 500 response", "Response row-count / content delta on differential condition"},
			FuzzSurface:     "http-param",
			FuzzMutators:    []string{"quote-unbalance", "sql-delimiter-inject", "type-confusion", "unicode-normalization"},
			FuzzSeeds:       []string{"1", "test", "a'"},
			FuzzOracles:     []string{"HTTP 5xx DB exception", "latency spike > 3s", "response structure change"},
		},
		{
			CWE: "CWE-78", Name: "OS Command Injection", Category: "combined",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-88", Name: "OS Command Injection", Abstraction: "Standard",
				Preconditions: []string{"Tainted input reaches shell/process execution API without argument-array isolation"},
				Mitigations:   []string{"Avoid shell=True / sh -c; pass arguments as array and validate against allowlist"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter", Tactic: "Execution", URL: "https://attack.mitre.org/techniques/T1059/"},
				{TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1190/"},
			},
			ProbeVectors:    []string{"Command separator character handling (; | & `)", "Subshell / newline delimiter boundary check"},
			ExpectedOracles: []string{"Process error / non-zero exit reflected in response", "Observable timing delta on benign delay probe"},
			FuzzSurface:     "http-param",
			FuzzMutators:    []string{"metachar-inject", "newline-crlf", "null-byte-truncation", "quote-escape"},
			FuzzSeeds:       []string{"normal", "a;b", "a|b"},
			FuzzOracles:     []string{"shell syntax error in logs/stderr", "unexpected child process spawn in sandbox"},
		},
		{
			CWE: "CWE-79", Name: "Cross-Site Scripting (XSS)", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-63", Name: "Cross-Site Scripting (XSS)", Abstraction: "Standard",
				Preconditions: []string{"Untrusted input rendered into DOM/HTML response without context-aware encoding"},
				Mitigations:   []string{"Use textContent or HTML-encode / DOMPurify before rendering"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1189", TechniqueName: "Drive-by Compromise", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1189/"},
				{TechniqueID: "T1059.007", TechniqueName: "JavaScript", Tactic: "Execution", URL: "https://attack.mitre.org/techniques/T1059/007/"},
			},
			ProbeVectors:    []string{"HTML tag boundary marker reflection check", "Attribute context breakout quote check"},
			ExpectedOracles: []string{"Unescaped angle brackets/quotes reflected in DOM or response body"},
		},
		{
			CWE: "CWE-22", Name: "Path Traversal", Category: "combined",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-126", Name: "Path Traversal", Abstraction: "Standard",
				Preconditions: []string{"User input used in filesystem path join without canonicalization and base-dir check"},
				Mitigations:   []string{"Resolve canonical path and verify prefix stays inside allowed root"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1083", TechniqueName: "File and Directory Discovery", Tactic: "Discovery", URL: "https://attack.mitre.org/techniques/T1083/"},
				{TechniqueID: "T1005", TechniqueName: "Data from Local System", Tactic: "Collection", URL: "https://attack.mitre.org/techniques/T1005/"},
			},
			ProbeVectors:    []string{"Relative parent-directory normalization check (../ and ..\\)", "URL-encoded separator bypass check (%2e%2e%2f)"},
			ExpectedOracles: []string{"Access to non-root file or distinct ENOENT/EACCES error revealing path resolution"},
			FuzzSurface:     "http-param",
			FuzzMutators:    []string{"dotdot-depth-sweep", "mixed-slash", "double-url-encode", "null-byte"},
			FuzzSeeds:       []string{"file.txt", "../file.txt", "..\\file.txt"},
			FuzzOracles:     []string{"unexpected file read outside base dir", "unhandled filesystem exception"},
		},
		{
			CWE: "CWE-918", Name: "Server-Side Request Forgery (SSRF)", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-664", Name: "Server Side Request Forgery", Abstraction: "Standard",
				Preconditions: []string{"Server performs outbound HTTP request to user-influenced URL without host/IP allowlist"},
				Mitigations:   []string{"Enforce scheme/host allowlist and block loopback/link-local/private IP ranges after DNS resolution"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1090", TechniqueName: "Proxy", Tactic: "Command and Control", URL: "https://attack.mitre.org/techniques/T1090/"},
				{TechniqueID: "T1552.005", TechniqueName: "Cloud Instance Metadata API", Tactic: "Credential Access", URL: "https://attack.mitre.org/techniques/T1552/005/"},
			},
			ProbeVectors:    []string{"Loopback/internal-listener callback probe to controlled test sink", "Scheme restriction check (http/https vs file/gopher)"},
			ExpectedOracles: []string{"Outbound connection observed on local verification listener", "Latency/error differential between reachable and closed internal ports"},
		},
		{
			CWE: "CWE-502", Name: "Deserialization of Untrusted Data", Category: "combined",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-586", Name: "Object Injection", Abstraction: "Standard",
				Preconditions: []string{"Untrusted serialized stream passed to native deserializer without type allowlist"},
				Mitigations:   []string{"Use safe data formats (JSON) or strict ObjectInputFilter / SafeLoader"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter", Tactic: "Execution", URL: "https://attack.mitre.org/techniques/T1059/"},
				{TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1190/"},
			},
			ProbeVectors:    []string{"Unexpected class/type tag handling probe", "Malformed serialized header boundary check"},
			ExpectedOracles: []string{"ClassCastException / deserializer gadget class resolution attempt in logs"},
			FuzzSurface:     "http-body",
			FuzzMutators:    []string{"magic-header-mutate", "nested-object-depth", "unexpected-type-tag"},
			FuzzSeeds:       []string{"{}", "rO0ABXNyAA=="},
			FuzzOracles:     []string{"unhandled deserializer crash", "excessive recursion / OOM"},
		},
		{
			CWE: "CWE-611", Name: "XML External Entity (XXE)", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-221", Name: "Data Serialization External Entities Blowup", Abstraction: "Standard",
				Preconditions: []string{"XML parser processes DOCTYPE / external entities from untrusted input"},
				Mitigations:   []string{"Disable DOCTYPE and external entity resolution in XML parser"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1005", TechniqueName: "Data from Local System", Tactic: "Collection", URL: "https://attack.mitre.org/techniques/T1005/"},
			},
			ProbeVectors:    []string{"DOCTYPE declaration acceptance check", "Internal entity expansion / DTD parser behavior check"},
			ExpectedOracles: []string{"XML parser resolves entity or returns DTD-processing error instead of rejecting DOCTYPE"},
		},
		{
			CWE: "CWE-119", Name: "Memory Buffer Boundary Violation", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-100", Name: "Overflow Buffers", Abstraction: "Standard",
				Preconditions: []string{"Fixed-size buffer receives unbounded input or unvalidated length field"},
				Mitigations:   []string{"Enforce bounds-checked copies and validate frame length headers before allocation"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"Oversized field length boundary check", "Length-header vs actual payload size mismatch"},
			ExpectedOracles: []string{"ASan/UBSan fault, SIGSEGV/SIGABRT, or process termination"},
			FuzzSurface:     "binary-frame",
			FuzzMutators:    []string{"length-boundary-sweep", "bit-flip", "truncate-payload", "repeat-bytes-2x-10x"},
			FuzzSeeds:       []string{"\\x00\\x04test", "AAAA"},
			FuzzOracles:     []string{"SIGSEGV / ASan heap-buffer-overflow / stack-buffer-overflow", "hang > 2s"},
		},
		{
			CWE: "CWE-120", Name: "Buffer Copy without Checking Size of Input", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-100", Name: "Overflow Buffers", Abstraction: "Standard",
				Preconditions: []string{"Unbounded copy (strcpy/sprintf/gets) on caller-supplied buffer"},
				Mitigations:   []string{"Replace with bounded copy (snprintf/strncpy) and explicit size checks"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"Incremental input length ramp (64, 256, 1024, 4096 bytes)"},
			ExpectedOracles: []string{"Stack/heap corruption detected by sanitizer or abnormal exit"},
			FuzzSurface:     "binary-frame",
			FuzzMutators:    []string{"length-ramp", "missing-null-terminator", "format-specifier-inject"},
			FuzzSeeds:       []string{"A", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
			FuzzOracles:     []string{"SIGSEGV / SIGABRT", "ASan stack-buffer-overflow"},
		},
		{
			CWE: "CWE-787", Name: "Out-of-bounds Write", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-100", Name: "Overflow Buffers", Abstraction: "Standard",
				Preconditions: []string{"Index or length derived from untrusted input exceeds destination buffer"},
				Mitigations:   []string{"Validate index and copy bounds against allocated buffer size"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"Negative/max-int index or length field boundary check"},
			ExpectedOracles: []string{"ASan out-of-bounds write or crash"},
			FuzzSurface:     "binary-frame",
			FuzzMutators:    []string{"int-boundary-values", "off-by-one-length", "havoc-byte-mutate"},
			FuzzSeeds:       []string{"\\xff\\xff\\xff\\xff"},
			FuzzOracles:     []string{"ASan out-of-bounds-write", "process crash"},
		},
		{
			CWE: "CWE-134", Name: "Externally-Controlled Format String", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-135", Name: "Format String Injection", Abstraction: "Standard",
				Preconditions: []string{"User input passed directly as format string argument to printf-family function"},
				Mitigations:   []string{"Always use literal format string \"%s\""},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"Format specifier token check (%s %x %n)"},
			ExpectedOracles: []string{"Formatted hex/pointer output leaked or crash on format specifier"},
			FuzzSurface:     "parser-input",
			FuzzMutators:    []string{"format-specifier-repeat"},
			FuzzSeeds:       []string{"%s%s%s%s", "%x.%x"},
			FuzzOracles:     []string{"SIGSEGV", "unexpected memory address formatting in output"},
		},
		{
			CWE: "CWE-190", Name: "Integer Overflow or Wraparound", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-92", Name: "Forced Integer Overflow", Abstraction: "Standard",
				Preconditions: []string{"Arithmetic on untrusted length/count wraps before allocation"},
				Mitigations:   []string{"Use checked integer arithmetic before allocation"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"MAX_INT / 0xFFFFFFFF boundary value in count/length field"},
			ExpectedOracles: []string{"UBSan signed-integer-overflow or small allocation followed by OOB write"},
			FuzzSurface:     "binary-frame",
			FuzzMutators:    []string{"int32-int64-max-boundaries", "zero-and-negative-lengths"},
			FuzzSeeds:       []string{"2147483647", "4294967295", "-1"},
			FuzzOracles:     []string{"UBSan overflow", "SIGSEGV / OOM"},
		},
		{
			CWE: "CWE-295", Name: "Improper Certificate Validation", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-94", Name: "Adversary in the Middle (AiTM)", Abstraction: "Standard",
				Preconditions: []string{"TLS client trusts self-signed/mismatched certificates or disables hostname verification"},
				Mitigations:   []string{"Remove custom TrustManager/HostnameVerifier bypasses and enforce strict TLS verification"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1557", TechniqueName: "Adversary-in-the-Middle", Tactic: "Credential Access", URL: "https://attack.mitre.org/techniques/T1557/"},
			},
			ProbeVectors:    []string{"Test proxy with untrusted self-signed certificate", "Mismatched CN/SAN hostname certificate test"},
			ExpectedOracles: []string{"Client completes TLS handshake and sends request instead of rejecting certificate"},
		},
		{
			CWE: "CWE-319", Name: "Cleartext Transmission of Sensitive Information", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-157", Name: "Sniffing Attacks", Abstraction: "Standard",
				Preconditions: []string{"Sensitive data or credentials transmitted over unencrypted HTTP/socket/serial channel"},
				Mitigations:   []string{"Enforce TLS 1.2+ with authenticated encryption"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1040", TechniqueName: "Network Sniffing", Tactic: "Credential Access", URL: "https://attack.mitre.org/techniques/T1040/"},
			},
			ProbeVectors:    []string{"Passive packet capture during authentication/data-exchange flow"},
			ExpectedOracles: []string{"Plaintext credentials, tokens, or payload fields visible in capture"},
		},
		{
			CWE: "CWE-798", Name: "Use of Hard-coded Credentials", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-191", Name: "Read Sensitive Constants Within an Executable", Abstraction: "Detailed",
				Preconditions: []string{"Static secret/password embedded in source or configuration"},
				Mitigations:   []string{"Rotate exposed credentials and load secrets from vault/environment"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1078", TechniqueName: "Valid Accounts", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1078/"},
				{TechniqueID: "T1552.001", TechniqueName: "Credentials In Files", Tactic: "Credential Access", URL: "https://attack.mitre.org/techniques/T1552/001/"},
			},
			ProbeVectors:    []string{"Verify whether discovered static credential is still accepted by target auth endpoint"},
			ExpectedOracles: []string{"Authentication succeeds with discovered credential"},
		},
		{
			CWE: "CWE-601", Name: "URL Redirection to Untrusted Site", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-194", Name: "Fake the Source of Data", Abstraction: "Standard",
				Preconditions: []string{"Redirect target URL taken from request parameter without origin allowlist"},
				Mitigations:   []string{"Restrict redirect targets to relative paths or allowlisted domains"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1189", TechniqueName: "Drive-by Compromise", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1189/"},
			},
			ProbeVectors:    []string{"External test domain in redirect parameter check"},
			ExpectedOracles: []string{"HTTP 302 Location header points to external domain"},
		},
		{
			CWE: "CWE-352", Name: "Cross-Site Request Forgery (CSRF)", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-62", Name: "Cross Site Request Forgery", Abstraction: "Standard",
				Preconditions: []string{"State-changing endpoint relies solely on ambient cookies without anti-CSRF token"},
				Mitigations:   []string{"Require anti-CSRF token and SameSite=Strict/Lax cookies"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1189", TechniqueName: "Drive-by Compromise", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1189/"},
			},
			ProbeVectors:    []string{"Replay state-changing request without CSRF header/token and with cross-origin Referer"},
			ExpectedOracles: []string{"Server returns 200 OK and mutates state without CSRF token validation"},
		},
		{
			CWE: "CWE-1333", Name: "Inefficient Regular Expression Complexity (ReDoS)", Category: "fuzz",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-492", Name: "Regular Expression Exponential Blowup", Abstraction: "Standard",
				Preconditions: []string{"Nested-quantifier regex evaluated on attacker-controlled string"},
				Mitigations:   []string{"Rewrite regex without catastrophic backtracking or use RE2/linear-time matcher"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1499.004", TechniqueName: "Application or System Exploitation", Tactic: "Impact", URL: "https://attack.mitre.org/techniques/T1499/004/"},
			},
			ProbeVectors:    []string{"Repeated pattern prefix followed by non-matching suffix"},
			ExpectedOracles: []string{"CPU spike / response latency > 2s on short input"},
			FuzzSurface:     "http-param",
			FuzzMutators:    []string{"repeat-prefix-with-mismatch-suffix"},
			FuzzSeeds:       []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"},
			FuzzOracles:     []string{"worker thread hang / timeout"},
		},
		{
			CWE: "CWE-506", Name: "Embedded Malicious Code (Supply Chain)", Category: "penetration",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-439", Name: "Manipulation During Distribution", Abstraction: "Standard",
				Preconditions: []string{"Dependency matches known malicious package advisory (MAL-*)"},
				Mitigations:   []string{"Remove malicious package immediately, audit build/runtime egress and secrets"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1195.002", TechniqueName: "Compromise Software Supply Chain", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1195/002/"},
			},
			ProbeVectors:    []string{"Verify install hooks / runtime DNS & outbound network activity in isolated sandbox"},
			ExpectedOracles: []string{"Unexpected postinstall execution or unauthorized outbound connection"},
		},
		{
			CWE: "CWE-20", Name: "Improper Input Validation", Category: "combined",
			CAPEC: []model.CAPECRef{{
				ID: "CAPEC-153", Name: "Input Data Manipulation", Abstraction: "Meta",
				Preconditions: []string{"Input accepted without strict schema, length, or type validation"},
				Mitigations:   []string{"Enforce strict allowlist schema validation at trust boundaries"},
			}},
			ATTACK: []model.ATTACKRef{
				{TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application", Tactic: "Initial Access", URL: "https://attack.mitre.org/techniques/T1190/"},
			},
			ProbeVectors:    []string{"Boundary, null, oversized, and unexpected-type input check"},
			ExpectedOracles: []string{"Unhandled 500 error, stack trace leak, or abnormal state transition"},
			FuzzSurface:     "http-param",
			FuzzMutators:    []string{"boundary-lengths", "type-confusion", "special-chars"},
			FuzzSeeds:       []string{"", "0", "-1", "null"},
			FuzzOracles:     []string{"unhandled exception / HTTP 500", "crash"},
		},
	}

	m := make(map[string]KnowledgeEntry, len(list))
	for _, e := range list {
		m[e.CWE] = e
	}
	// Aliases for closely related CWEs
	m["CWE-77"] = m["CWE-78"]
	m["CWE-121"] = m["CWE-120"]
	m["CWE-122"] = m["CWE-120"]
	m["CWE-327"] = m["CWE-319"]
	m["CWE-94"] = m["CWE-78"]
	return m
}
