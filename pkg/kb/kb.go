// Package kb holds what is known about weaknesses: CWE -> CAPEC -> ATT&CK, how to check them and with which tools.
// All of it is data. The built-in part (data/*.json) has the same format as the files of a pack or of a user.
package kb

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"auscultix-attack/pkg/model"
)

const Format = "auscultix-attack/1"

//go:embed data/*.json
var builtin embed.FS

type KnowledgeEntry struct {
	CWE             string               `json:"cwe"`
	Aliases         []string             `json:"aliases,omitempty"`   // related CWEs without knowledge of their own
	RuleIDs         []string             `json:"ruleIds,omitempty"`   // findings of these rules use this entry whatever their CWE
	RuleWords       []string             `json:"ruleWords,omitempty"` // for findings without a known CWE: part of the rule id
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

	// Read by Auscultix itself, not by this engine.
	Precondition string `json:"precondition,omitempty"`
	Mitigation   string `json:"mitigation,omitempty"`
	Describe     string `json:"describe,omitempty"`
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

// Tool is a tool that suits every scenario that meets one of its conditions.
type Tool struct {
	model.ToolPlaybook
	When When `json:"when"`
}

type When struct {
	Runtimes  []string `json:"runtimes,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
	CWEs      []string `json:"cwes,omitempty"`
	Network   bool     `json:"network,omitempty"`   // a network interface is linked
	Cleartext bool     `json:"cleartext,omitempty"` // it has no TLS
}

// Environment tells the runtime and the framework from the code of a finding. The first that matches counts.
type Environment struct {
	Name       string   `json:"name"`
	Languages  []string `json:"languages,omitempty"`  // empty: all
	Contains   []string `json:"contains,omitempty"`   // one of these, in any case; empty: always
	Ecosystems []string `json:"ecosystems,omitempty"` // SCA package types this runtime covers (npm, maven, ...); SCA only
	Runtime    string   `json:"runtime"`
	Framework  string   `json:"framework,omitempty"`
	Note       string   `json:"note,omitempty"`
}

type Remove struct {
	Rules        []string `json:"rules,omitempty"` // CWE or rule id: no scenario for it
	Profiles     []string `json:"profiles,omitempty"`
	Tools        []string `json:"tools,omitempty"`
	Environments []string `json:"environments,omitempty"`
}

type bundle struct {
	Format       string                `json:"format"`
	Note         string                `json:"note,omitempty"`
	Rules        []KnowledgeEntry      `json:"rules,omitempty"`
	Profiles     []ProtocolProfileRule `json:"profiles,omitempty"`
	Tools        []Tool                `json:"tools,omitempty"`
	Environments []Environment         `json:"environments,omitempty"`
	Remove       *Remove               `json:"remove,omitempty"`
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
	Profiles      []ProtocolProfileRule
	Tools         []Tool
	Environments  []Environment
	PackVersion   string

	aliases      map[string]string // CWE -> CWE with knowledge
	words        []ruleWord
	skip         map[string]bool
	removedTools map[string]bool
}

type ruleWord struct{ word, cwe string }

// Load reads the built-in knowledge and then the pack, which may change it.
func Load(packDir string) (*KnowledgeBase, error) {
	kb := &KnowledgeBase{
		Entries:       map[string]KnowledgeEntry{},
		RuleOverrides: map[string]KnowledgeEntry{},
		aliases:       map[string]string{},
		skip:          map[string]bool{},
		removedTools:  map[string]bool{},
	}
	names, err := fs.Glob(builtin, "data/*.json")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		data, err := builtin.ReadFile(name)
		if err == nil {
			err = kb.apply(data, true, false)
		}
		if err != nil {
			return nil, fmt.Errorf("built-in %s: %w", name, err)
		}
	}
	if packDir == "" {
		return kb, nil
	}
	raw, err := os.ReadFile(filepath.Join(packDir, "manifest.json"))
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
	files := make([]string, 0, len(man.Files))
	for rel := range man.Files {
		files = append(files, rel)
	}
	sort.Strings(files)
	for _, rel := range files {
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return nil, fmt.Errorf("pack file outside the pack: %s", rel)
		}
		data, err := os.ReadFile(filepath.Join(packDir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, fmt.Errorf("pack file read failed (%s): %w", rel, err)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), man.Files[rel]) {
			return nil, fmt.Errorf("pack file sha256 mismatch: %s", rel)
		}
		if strings.HasSuffix(strings.ToLower(rel), ".json") {
			if err := kb.apply(data, false, true); err != nil {
				return nil, fmt.Errorf("pack rules parse failed (%s): %w", rel, err)
			}
		}
	}
	kb.PackVersion = man.Version
	return kb, nil
}

// LoadCustomRules reads the files of a user, or all .json files of a folder in the order of their names.
func (kb *KnowledgeBase) LoadCustomRules(paths []string) error {
	for _, p := range paths {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("custom rules path %s: %w", p, err)
		}
		err = filepath.WalkDir(p, func(fp string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || info.IsDir() && !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
				return nil
			}
			data, err := os.ReadFile(fp)
			if err != nil {
				return err
			}
			if err := kb.apply(data, true, true); err != nil {
				return fmt.Errorf("%s: %w", fp, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// apply adds a file. strict refuses names that mean nothing, so that a typing error does not go unnoticed; a pack also
// has files for others. With first, new profiles and environments come before those that are there.
func (kb *KnowledgeBase) apply(data []byte, strict, first bool) error {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 {
		return nil
	}
	var b bundle
	dec := json.NewDecoder(bytes.NewReader(data))
	if strict {
		dec.DisallowUnknownFields()
	}
	var err error
	if data[0] == '{' {
		if !strict {
			var head struct {
				Format string `json:"format"`
			}
			if json.Unmarshal(data, &head) != nil || head.Format == "" {
				var any map[string]json.RawMessage
				if err := json.Unmarshal(data, &any); err != nil {
					return err
				}
				if _, ok := any["rules"]; !ok {
					return nil // such as the translations of a pack
				}
			}
		}
		err = dec.Decode(&b)
	} else {
		err = dec.Decode(&b.Rules)
	}
	if err != nil {
		return err
	}
	if b.Format != "" && b.Format != Format {
		return fmt.Errorf("unsupported attack rules format %q (expected %s)", b.Format, Format)
	}

	if r := b.Remove; r != nil {
		for _, id := range r.Rules {
			kb.skip[ruleKey(id)] = true
		}
		for _, name := range r.Tools {
			kb.removedTools[strings.ToLower(name)] = true
		}
		kb.Profiles = slices.DeleteFunc(kb.Profiles, func(p ProtocolProfileRule) bool { return slices.Contains(r.Profiles, p.Name) })
		kb.Environments = slices.DeleteFunc(kb.Environments, func(e Environment) bool { return slices.Contains(r.Environments, e.Name) })
	}
	for i, e := range b.Rules {
		if e.CWE == "" && len(e.RuleIDs) == 0 {
			return fmt.Errorf("rules[%d]: cwe or ruleIds is required", i)
		}
		if e.Category != "" && !slices.Contains([]string{"penetration", "fuzz", "combined"}, e.Category) {
			return fmt.Errorf("rules[%d]: category %q (penetration, fuzz or combined)", i, e.Category)
		}
		if e.CWE != "" {
			e.CWE = NormalizeCWE(e.CWE)
			e = merged(kb.Entries[e.CWE], e)
			if e.Category == "" {
				e.Category = "penetration"
			}
			kb.Entries[e.CWE] = e
			delete(kb.skip, e.CWE)
		}
		for _, a := range e.Aliases {
			kb.aliases[NormalizeCWE(a)] = e.CWE
		}
		for _, w := range e.RuleWords {
			kb.words = append(kb.words, ruleWord{strings.ToLower(w), e.CWE})
		}
		for _, id := range e.RuleIDs {
			if key := strings.ToLower(strings.TrimSpace(id)); key != "" {
				kb.RuleOverrides[key] = e
				delete(kb.skip, key)
			}
		}
	}
	var profiles []ProtocolProfileRule
	for i, p := range b.Profiles {
		if p.Name == "" {
			return fmt.Errorf("profiles[%d]: name is required", i)
		}
		if at := slices.IndexFunc(kb.Profiles, func(x ProtocolProfileRule) bool { return x.Name == p.Name }); at >= 0 {
			kb.Profiles[at] = merged(kb.Profiles[at], p)
		} else if len(p.MatchKeywords) == 0 {
			return fmt.Errorf("profiles[%d] (%s): matchKeywords is required", i, p.Name)
		} else {
			profiles = append(profiles, p)
		}
	}
	kb.Profiles = join(kb.Profiles, profiles, first)
	for i, t := range b.Tools {
		if t.Tool == "" || len(t.Methods) == 0 {
			return fmt.Errorf("tools[%d]: tool and methods are required", i)
		}
		delete(kb.removedTools, strings.ToLower(t.Tool))
		if at := slices.IndexFunc(kb.Tools, func(x Tool) bool { return x.Tool == t.Tool }); at >= 0 {
			kb.Tools[at] = t
		} else {
			kb.Tools = append(kb.Tools, t)
		}
	}
	var envs []Environment
	for i, e := range b.Environments {
		if e.Name == "" || e.Runtime == "" {
			return fmt.Errorf("environments[%d]: name and runtime are required", i)
		}
		for j := range e.Contains {
			e.Contains[j] = strings.ToLower(e.Contains[j])
		}
		if at := slices.IndexFunc(kb.Environments, func(x Environment) bool { return x.Name == e.Name }); at >= 0 {
			kb.Environments[at] = e
		} else {
			envs = append(envs, e)
		}
	}
	kb.Environments = join(kb.Environments, envs, first)
	return nil
}

func join[T any](old, add []T, first bool) []T {
	if first {
		return append(add, old...)
	}
	return append(old, add...)
}

// merged is old with everything that change has.
func merged[T any](old, change T) T {
	from, to := reflect.ValueOf(change), reflect.ValueOf(&old).Elem()
	for i := range from.NumField() {
		if f := from.Field(i); !f.IsZero() {
			to.Field(i).Set(f)
		}
	}
	return old
}

func ruleKey(id string) string {
	if up := strings.ToUpper(strings.TrimSpace(id)); strings.HasPrefix(up, "CWE-") {
		return up
	}
	return strings.ToLower(strings.TrimSpace(id))
}

// Skipped tells whether a user removed the rule or the weakness.
func (kb *KnowledgeBase) Skipped(cwe, ruleID string) bool {
	return kb.skip[NormalizeCWE(cwe)] || kb.skip[strings.ToLower(strings.TrimSpace(ruleID))]
}

func (kb *KnowledgeBase) ToolRemoved(name string) bool { return kb.removedTools[strings.ToLower(name)] }

// Knows tells whether there is knowledge about this weakness, a related one or this rule.
func (kb *KnowledgeBase) Knows(cwe, ruleID string) bool {
	_, byCWE := kb.Entries[NormalizeCWE(cwe)]
	byCWE = byCWE || kb.aliases[NormalizeCWE(cwe)] != ""
	_, byRule := kb.RuleOverrides[strings.ToLower(strings.TrimSpace(ruleID))]
	return byCWE || byRule
}

// LookupAny returns the knowledge for a finding and the CWE of cwes that it was chosen by: the rule, a CWE that is
// known, a CWE related to a known one, words in the rule id, and at last CWE-20.
func (kb *KnowledgeBase) LookupAny(cwes []string, ruleID, vulnID string) (KnowledgeEntry, string) {
	if rid := strings.ToLower(strings.TrimSpace(ruleID)); rid != "" {
		if e, ok := kb.RuleOverrides[rid]; ok {
			return e, NormalizeCWE(e.CWE)
		}
	}
	for _, raw := range cwes {
		if e, ok := kb.Entries[NormalizeCWE(raw)]; ok {
			return e, NormalizeCWE(raw)
		}
	}
	for _, raw := range cwes {
		if e, ok := kb.Entries[kb.aliases[NormalizeCWE(raw)]]; ok {
			return e, NormalizeCWE(raw)
		}
	}
	first := ""
	if len(cwes) > 0 {
		first = NormalizeCWE(cwes[0])
	}
	if strings.HasPrefix(strings.ToUpper(vulnID), "MAL-") {
		return kb.Entries["CWE-506"], first
	}
	low := strings.ToLower(ruleID)
	for _, w := range kb.words {
		if strings.Contains(low, w.word) {
			return kb.Entries[w.cwe], first
		}
	}
	return kb.Entries["CWE-20"], first
}

func (kb *KnowledgeBase) Lookup(cwe, ruleID, vulnID string) KnowledgeEntry {
	var cwes []string
	if cwe != "" {
		cwes = []string{cwe}
	}
	e, _ := kb.LookupAny(cwes, ruleID, vulnID)
	return e
}

func NormalizeCWE(cwe string) string {
	s := strings.ToUpper(strings.TrimSpace(cwe))
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, " ,;:("); idx > 0 {
		s = s[:idx]
	}
	if !strings.HasPrefix(s, "CWE-") {
		s = "CWE-" + s
	}
	return s
}
