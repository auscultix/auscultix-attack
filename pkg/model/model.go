package model

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FlexStringSlice unmarshals either a JSON string or a JSON array of strings.
type FlexStringSlice []string

func (f *FlexStringSlice) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*f = nil
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*f = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single != "" {
		*f = []string{single}
	}
	return nil
}

func (f FlexStringSlice) First() string {
	if len(f) > 0 {
		return f[0]
	}
	return ""
}

// FlexAuth unmarshals either a bool or a []string (e.g. ["API Key"]) from auscultix-iface.
type FlexAuth struct {
	Known    bool // the report says something about it
	Required bool
	Methods  []string
}

func (a *FlexAuth) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	if s == "true" || s == "false" {
		var b bool
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		a.Known, a.Required = true, b
		return nil
	}
	var methods []string
	if err := json.Unmarshal(data, &methods); err == nil {
		a.Known = true
		a.Methods = methods
		a.Required = len(methods) > 0
		return nil
	}
	var one string
	if err := json.Unmarshal(data, &one); err == nil && one != "" {
		a.Known = true
		a.Methods = []string{one}
		a.Required = true
		return nil
	}
	return nil
}

// FlexTextList unmarshals a string, []string, object, or []object into readable string tokens.
type FlexTextList []string

func (l *FlexTextList) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var one string
		if err := json.Unmarshal(data, &one); err != nil {
			return err
		}
		if one != "" {
			*l = []string{one}
		}
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var raw []json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		var out []string
		for _, item := range raw {
			out = append(out, extractItemText(item))
		}
		*l = out
		return nil
	}
	if strings.HasPrefix(s, "{") {
		txt := extractItemText(data)
		if txt != "" {
			*l = []string{txt}
		}
		return nil
	}
	return nil
}

func extractItemText(raw json.RawMessage) string {
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return str
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, k := range []string{"bytes", "value", "name", "type", "algo", "algorithm", "hex", "sync", "field", "expr"} {
			if v, ok := obj[k]; ok && v != nil {
				return fmt.Sprint(v)
			}
		}
		b, _ := json.Marshal(obj)
		return string(b)
	}
	return strings.TrimSpace(string(raw))
}

// Input types compatible with auscultix-sast, auscultix-sbom, and auscultix-iface outputs.

type TaintStep struct {
	Line int    `json:"line"`
	Code string `json:"code"`
	Kind string `json:"kind"`
	File string `json:"file,omitempty"`
}

type SASTFinding struct {
	ID         string      `json:"id"`
	RuleID     string      `json:"ruleId"`
	Type       string      `json:"type"`
	Severity   string      `json:"severity"`
	Language   string      `json:"language"`
	File       string      `json:"file"`
	Line       int         `json:"line"`
	Function   string      `json:"function,omitempty"`
	Message    string      `json:"message"`
	Snippet    string      `json:"snippet,omitempty"`
	CWE        string      `json:"cwe,omitempty"`
	OWASP      string      `json:"owasp,omitempty"`
	Confidence string      `json:"confidence,omitempty"`
	TaintPath  []TaintStep `json:"taintPath,omitempty"`
}

type SASTReport struct {
	Target   string        `json:"target,omitempty"`
	Findings []SASTFinding `json:"findings"`
}

type VulnMatch struct {
	PackageID      string          `json:"packageId"`
	PackageName    string          `json:"packageName"`
	PackageVersion string          `json:"packageVersion"`
	PackageType    string          `json:"packageType,omitempty"`
	VulnID         string          `json:"vulnId"`
	Aliases        []string        `json:"aliases,omitempty"`
	Severity       string          `json:"severity"`
	CvssScore      float64         `json:"cvssScore,omitempty"`
	IsKEV          bool            `json:"isKEV,omitempty"`
	EPSS           float64         `json:"epss,omitempty"`
	Summary        string          `json:"summary,omitempty"`
	CWE            FlexStringSlice `json:"cwe,omitempty"`
	Reachability   string          `json:"reachability,omitempty"` // reachable | imported | unreachable
}

type ScanReport struct {
	Matches []VulnMatch `json:"matches"`
	SBOM    struct {
		Packages []Package `json:"packages"`
	} `json:"sbom"`
}

type Package struct {
	ID    string `json:"id"`
	Scope string `json:"scope,omitempty"`
}

type HTTPRoute struct {
	Method string   `json:"method,omitempty"`
	Path   string   `json:"path,omitempty"`
	Line   int      `json:"line,omitempty"`
	Auth   FlexAuth `json:"auth,omitempty"`
}

type FrameSpec struct {
	Sync     FlexTextList `json:"sync,omitempty"`
	Lengths  FlexTextList `json:"lengths,omitempty"`
	Fields   FlexTextList `json:"fields,omitempty"`
	Checksum FlexTextList `json:"checksum,omitempty"`
}

type HTTPSpec struct {
	Routes []HTTPRoute `json:"routes,omitempty"`
	Auth   FlexAuth    `json:"auth,omitempty"`
}

type InterfaceSpec struct {
	HTTP  *HTTPSpec  `json:"http,omitempty"`
	Frame *FrameSpec `json:"frame,omitempty"`
}

type IfaceFlowHop struct {
	Loc  string `json:"loc,omitempty"`
	Expr string `json:"expr,omitempty"`
	Note string `json:"note,omitempty"`
}

type IfaceFlowValue struct {
	Kind   string         `json:"kind,omitempty"`
	Text   string         `json:"text,omitempty"`
	Source string         `json:"source,omitempty"`
	Chain  []IfaceFlowHop `json:"chain,omitempty"`
}

type IfaceFlow struct {
	Role   string           `json:"role,omitempty"`
	Expr   string           `json:"expr,omitempty"`
	Sink   string           `json:"sink,omitempty"`
	Loc    string           `json:"loc,omitempty"`
	Line   int              `json:"line,omitempty"`
	Func   string           `json:"func,omitempty"`
	Values []IfaceFlowValue `json:"values,omitempty"`
}

type InterfaceItem struct {
	UID       string         `json:"uid"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Direction string         `json:"direction,omitempty"`
	Protocol  string         `json:"protocol,omitempty"`
	TLS       *bool          `json:"tls,omitempty"` // nil: does not apply or not known
	File      string         `json:"file,omitempty"`
	Path      string         `json:"path,omitempty"`
	Paths     []string       `json:"paths,omitempty"`
	Line      int            `json:"line,omitempty"`
	Subtypes  []string       `json:"subtypes,omitempty"`
	Notes     []string       `json:"notes,omitempty"`
	Spec      *InterfaceSpec `json:"spec,omitempty"`
	Flows     []IfaceFlow    `json:"flows,omitempty"`
}

type IfaceReport struct {
	Interfaces []InterfaceItem `json:"interfaces"`
}

// Output types for auscultix-attack.

type CAPECRef struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Abstraction   string   `json:"abstraction,omitempty"`
	Preconditions []string `json:"preconditions,omitempty"`
	Mitigations   []string `json:"mitigations,omitempty"`
}

type ATTACKRef struct {
	TechniqueID   string `json:"techniqueId"`
	TechniqueName string `json:"techniqueName"`
	Tactic        string `json:"tactic"`
	URL           string `json:"url,omitempty"`
}

type ScenarioStep struct {
	Order       int            `json:"order"`
	Phase       string         `json:"phase"`             // recon, entry, delivery, trigger, oracle
	StepKey     string         `json:"stepKey,omitempty"` // structured key for localization
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Target      string         `json:"target,omitempty"`
	Oracle      string         `json:"oracle,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

type FuzzSpec struct {
	TargetSurface string   `json:"targetSurface"`
	Protocol      string   `json:"protocol,omitempty"`
	Mutators      []string `json:"mutators"`
	Seeds         []string `json:"seeds,omitempty"`
	Oracles       []string `json:"oracles"`
	HarnessDraft  string   `json:"harnessDraft,omitempty"`
}

type ToolCommand struct {
	Method  string `json:"method"`
	Command string `json:"command"`
	Notes   string `json:"notes,omitempty"`
}

type ToolPlaybook struct {
	Tool    string        `json:"tool"`
	License string        `json:"license,omitempty"`
	Purpose string        `json:"purpose"`
	Methods []ToolCommand `json:"methods"`
}

type PenetrationSpec struct {
	EntryPoint      string         `json:"entryPoint,omitempty"`
	Preconditions   []string       `json:"preconditions,omitempty"`
	ProbeVectors    []string       `json:"probeVectors"`
	ExpectedOracles []string       `json:"expectedOracles"`
	ProbeTemplate   string         `json:"probeTemplate,omitempty"`
	Tools           []ToolPlaybook `json:"tools,omitempty"`
}

type EnvironmentContext struct {
	Runtime      string   `json:"runtime,omitempty"`      // web-backend, browser-dom, android, native, cli, library
	Language     string   `json:"language,omitempty"`     // javascript, typescript, python, java, kotlin, c, cpp, ...
	Framework    string   `json:"framework,omitempty"`    // express, spring, django, android-sdk, ...
	Protocol     string   `json:"protocol,omitempty"`     // http, https, mqtt, modbus, dicom, hl7, grpc, websocket, serial, ...
	TLSEnabled   *bool    `json:"tlsEnabled,omitempty"`   // nil if unknown/not-network
	AuthRequired *bool    `json:"authRequired,omitempty"` // nil if unknown
	ContextNotes []string `json:"contextNotes,omitempty"`
}

type AttackScenario struct {
	ID            string              `json:"id"`
	Category      string              `json:"category"` // penetration | fuzz | combined
	Title         string              `json:"title"`
	Priority      string              `json:"priority"` // CRITICAL | HIGH | MEDIUM | LOW
	Score         float64             `json:"score"`
	SourceKind    string              `json:"sourceKind"` // sast | sca
	SourceID      string              `json:"sourceId"`   // ruleId or vulnId
	CWE           string              `json:"cwe,omitempty"`
	MappedFrom    string              `json:"mappedFrom,omitempty"` // fallback knowledge CWE when original CWE is not directly in KB
	File          string              `json:"file,omitempty"`
	Line          int                 `json:"line,omitempty"`
	Function      string              `json:"function,omitempty"`
	InterfaceUIDs []string            `json:"interfaceUids,omitempty"`
	LinkBasis     string              `json:"linkBasis,omitempty"` // dataflow | same-file | name | guess | none
	Reachable     bool                `json:"reachable"`
	Environment   *EnvironmentContext `json:"environment,omitempty"`
	CAPEC         []CAPECRef          `json:"capec,omitempty"`
	ATTACK        []ATTACKRef         `json:"attack,omitempty"`
	Steps         []ScenarioStep      `json:"steps"`
	Penetration   *PenetrationSpec    `json:"penetration,omitempty"`
	Fuzz          *FuzzSpec           `json:"fuzz,omitempty"`
	Mermaid       string              `json:"mermaid,omitempty"`
}

type Summary struct {
	Total       int            `json:"total"`
	Critical    int            `json:"critical"`
	High        int            `json:"high"`
	Medium      int            `json:"medium"`
	Low         int            `json:"low"`
	Reachable   int            `json:"reachable"`
	ByCategory  map[string]int `json:"byCategory"`
	ByTactic    map[string]int `json:"byTactic"`
	CAPECCount  int            `json:"capecCount"`
	ATTACKCount int            `json:"attackCount"`
}

type Report struct {
	Tool        string `json:"tool"`
	ToolVersion string `json:"toolVersion"`
	// Engine and Version repeat Tool and ToolVersion under the header names other Auscultix engines use.
	Engine      string           `json:"engine,omitempty"`
	Version     string           `json:"version,omitempty"`
	CreatedAt   string           `json:"createdAt"`
	DurationMs  int64            `json:"durationMs"`
	PackVersion string           `json:"packVersion,omitempty"`
	Summary     Summary          `json:"summary"`
	Scenarios   []AttackScenario `json:"scenarios"`
}
