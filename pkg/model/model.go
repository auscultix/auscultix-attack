package model

// Input types compatible with auscultix-sast, auscultix-sbom, and auscultix-iface outputs.

type TaintStep struct {
	Line int    `json:"line"`
	Code string `json:"code"`
	Kind string `json:"kind"`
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
	PackageID      string   `json:"packageId"`
	PackageName    string   `json:"packageName"`
	PackageVersion string   `json:"packageVersion"`
	PackageType    string   `json:"packageType,omitempty"`
	VulnID         string   `json:"vulnId"`
	Aliases        []string `json:"aliases,omitempty"`
	Severity       string   `json:"severity"`
	CvssScore      float64  `json:"cvssScore,omitempty"`
	IsKEV          bool     `json:"isKEV,omitempty"`
	EPSS           float64  `json:"epss,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	CWE            string   `json:"cwe,omitempty"`
}

type ScanReport struct {
	Matches []VulnMatch `json:"matches"`
}

type HTTPRoute struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Auth   bool   `json:"auth,omitempty"`
}

type FrameSpec struct {
	Sync     string   `json:"sync,omitempty"`
	Lengths  []string `json:"lengths,omitempty"`
	Fields   []string `json:"fields,omitempty"`
	Checksum string   `json:"checksum,omitempty"`
}

type HTTPSpec struct {
	Routes []HTTPRoute `json:"routes,omitempty"`
	Auth   bool        `json:"auth,omitempty"`
}

type InterfaceSpec struct {
	HTTP  *HTTPSpec  `json:"http,omitempty"`
	Frame *FrameSpec `json:"frame,omitempty"`
}

type InterfaceItem struct {
	UID       string         `json:"uid"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Direction string         `json:"direction,omitempty"`
	Protocol  string         `json:"protocol,omitempty"`
	TLS       bool           `json:"tls,omitempty"`
	File      string         `json:"file,omitempty"`
	Line      int            `json:"line,omitempty"`
	Subtypes  []string       `json:"subtypes,omitempty"`
	Notes     []string       `json:"notes,omitempty"`
	Spec      *InterfaceSpec `json:"spec,omitempty"`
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
	Order       int    `json:"order"`
	Phase       string `json:"phase"` // recon, entry, delivery, trigger, oracle
	Title       string `json:"title"`
	Description string `json:"description"`
	Target      string `json:"target,omitempty"`
	Oracle      string `json:"oracle,omitempty"`
}

type FuzzSpec struct {
	TargetSurface string   `json:"targetSurface"`
	Protocol      string   `json:"protocol,omitempty"`
	Mutators      []string `json:"mutators"`
	Seeds         []string `json:"seeds"`
	Oracles       []string `json:"oracles"`
	HarnessDraft  string   `json:"harnessDraft,omitempty"`
}

type PenetrationSpec struct {
	EntryPoint      string   `json:"entryPoint,omitempty"`
	Preconditions   []string `json:"preconditions,omitempty"`
	ProbeVectors    []string `json:"probeVectors"`
	ExpectedOracles []string `json:"expectedOracles"`
	ProbeTemplate   string   `json:"probeTemplate,omitempty"`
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
	File          string              `json:"file,omitempty"`
	Line          int                 `json:"line,omitempty"`
	Function      string              `json:"function,omitempty"`
	InterfaceUIDs []string            `json:"interfaceUids,omitempty"`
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
	Tool        string           `json:"tool"`
	ToolVersion string           `json:"toolVersion"`
	CreatedAt   string           `json:"createdAt"`
	DurationMs  int64            `json:"durationMs"`
	PackVersion string           `json:"packVersion,omitempty"`
	Summary     Summary          `json:"summary"`
	Scenarios   []AttackScenario `json:"scenarios"`
}
