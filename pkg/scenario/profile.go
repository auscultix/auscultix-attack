package scenario

import (
	"fmt"
	"strings"

	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
)

// ProtocolProfile is a declarative plugin describing protocol-specific probe and fuzzing behavior.
type ProtocolProfile struct {
	Name          string
	MatchKeywords []string
	FuzzSurface   string
	Mutators      []string
	Seeds         []string
	ProbeSnippet  string
}

var protocolProfiles []ProtocolProfile

// RegisterProtocolProfile registers a new protocol specialization profile.
func RegisterProtocolProfile(p ProtocolProfile) {
	if p.Name == "" {
		return
	}
	for i, existing := range protocolProfiles {
		if existing.Name == p.Name {
			protocolProfiles[i] = p
			return
		}
	}
	protocolProfiles = append(protocolProfiles, p)
}

func init() {
	RegisterProtocolProfile(ProtocolProfile{
		Name: "dicom", MatchKeywords: []string{"dicom"}, FuzzSurface: "dicom-pdu",
		Mutators:     []string{"pdu-length-mismatch", "ae-title-overflow", "vr-length-mutate"},
		Seeds:        []string{"DICM", `\x01\x00\x00\x00\x00\x40`},
		ProbeSnippet: "# DICOM Association / PDU length boundary probe (A-ASSOCIATE-RQ)\n",
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "hl7", MatchKeywords: []string{"hl7"}, FuzzSurface: "hl7-mllp",
		Mutators:     []string{"mllp-delimiter-strip", "segment-field-overflow", "encoding-chars-mutate"},
		Seeds:        []string{`\x0bMSH|^~\\&|APP|FAC|||20261210||ADT^A01|1|P|2.5\x1c\x0d`},
		ProbeSnippet: "# HL7 MLLP framing probe (0x0B + MSH|^~\\&|... + 0x1C 0x0D)\n",
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "mqtt", MatchKeywords: []string{"mqtt"}, FuzzSurface: "mqtt-packet",
		Mutators:     []string{"topic-wildcard-inject", "qos-flag-mutate", "remaining-length-varint"},
		Seeds:        []string{"test/topic", "a/+/b", "a/#"},
		ProbeSnippet: "mosquitto_pub -h 127.0.0.1 -t \"test/+/probe\" -m \"<BOUNDARY_PROBE>\"\n",
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "modbus", MatchKeywords: []string{"modbus"}, FuzzSurface: "modbus-pdu",
		Mutators:     []string{"function-code-sweep", "register-count-boundary", "unit-id-mutate"},
		Seeds:        []string{`\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01`},
		ProbeSnippet: "# Modbus TCP boundary probe: Function Code 0x03/0x10 register boundary check\n",
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "grpc", MatchKeywords: []string{"grpc"}, FuzzSurface: "grpc-protobuf",
		Mutators: []string{"varint-overflow", "wire-type-mismatch", "nested-message-depth"},
		Seeds:    []string{`\x08\x96\x01`, `\x12\x04test`},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "websocket", MatchKeywords: []string{"websocket"}, FuzzSurface: "websocket-frame",
		Mutators: []string{"opcode-reserved-mutate", "mask-bit-flip", "fragmented-payload"},
		Seeds:    []string{`\x81\x84\x00\x00\x00\x00test`},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "ble", MatchKeywords: []string{"ble", "bluetooth"}, FuzzSurface: "ble-gatt",
		Mutators: []string{"characteristic-length-overflow", "invalid-att-opcode"},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "serial", MatchKeywords: []string{"serial", "uart"}, FuzzSurface: "binary-frame",
		Mutators: []string{"length-boundary-sweep", "bit-flip"},
	})
}

func lookupProtocolProfile(name string) (ProtocolProfile, bool) {
	for _, p := range protocolProfiles {
		if p.Name == name {
			return p, true
		}
	}
	return ProtocolProfile{}, false
}

func inferSASTEnvironment(f model.SASTFinding, ifaces []model.InterfaceItem) *model.EnvironmentContext {
	lang := strings.ToLower(strings.TrimSpace(f.Language))
	env := &model.EnvironmentContext{
		Language: lang,
	}

	var codeBlob strings.Builder
	codeBlob.WriteString(strings.ToLower(f.RuleID + " " + f.Snippet + " " + f.Message + " "))
	for _, tp := range f.TaintPath {
		codeBlob.WriteString(strings.ToLower(tp.Code))
		codeBlob.WriteByte(' ')
	}
	blob := codeBlob.String()

	// 1. Infer Framework & Runtime (language-scoped for B-50)
	switch {
	case strings.Contains(blob, "android") || strings.Contains(blob, "getintent") || strings.Contains(blob, "getstringextra") ||
		strings.Contains(blob, "webview") || strings.Contains(blob, "rawquery") || strings.Contains(blob, "@javascriptinterface"):
		env.Runtime = "android"
		env.Framework = "android-sdk"
		env.ContextNotes = append(env.ContextNotes, "Android IPC/WebView/SQLite component boundary")
	case f.RuleID == "js-xss-taint" && (strings.Contains(blob, "location.hash") || strings.Contains(blob, "location.search") || strings.Contains(blob, "innerhtml") || strings.Contains(blob, "document.write")):
		env.Runtime = "browser-dom"
		env.Framework = "browser-dom"
		env.ContextNotes = append(env.ContextNotes, "Client-side DOM sink (browser execution context)")
	case lang == "c" || lang == "cpp":
		env.Runtime = "native"
		env.ContextNotes = append(env.ContextNotes, "Native C/C++ memory/process boundary")
	default:
		env.Runtime = "web-backend"
		switch lang {
		case "javascript", "typescript":
			if strings.Contains(blob, "req.query") || strings.Contains(blob, "req.body") || strings.Contains(blob, "express") || strings.Contains(blob, "res.send") {
				env.Framework = "express"
			}
		case "java", "kotlin":
			if strings.Contains(blob, "@requestparam") || strings.Contains(blob, "@requestbody") || strings.Contains(blob, "jdbctemplate") {
				env.Framework = "spring"
			} else if strings.Contains(blob, "getparameter(") || strings.Contains(blob, "httpservlet") {
				env.Framework = "servlet"
			}
		case "python":
			if strings.Contains(blob, "request.args") || strings.Contains(blob, "request.form") || strings.Contains(blob, "flask") {
				env.Framework = "flask"
			} else if strings.Contains(blob, "request.get") || strings.Contains(blob, "request.post") || strings.Contains(blob, "django") {
				env.Framework = "django"
			}
		case "go":
			if strings.Contains(blob, "gin.") {
				env.Framework = "gin"
			}
		case "php":
			if strings.Contains(blob, "$_get") || strings.Contains(blob, "$_post") {
				env.Framework = "php-web"
			}
		}
	}

	// 2. Infer Protocol, TLS, Auth from linked interfaces
	enrichEnvFromInterfaces(env, ifaces)
	return env
}

func inferSCAEnvironment(m model.VulnMatch, ifaces []model.InterfaceItem) *model.EnvironmentContext {
	env := &model.EnvironmentContext{
		Runtime:   "library",
		Framework: m.PackageType,
	}
	switch strings.ToLower(m.PackageType) {
	case "npm", "maven", "pypi", "composer", "gem":
		env.Runtime = "web-backend"
	case "binary", "cpp":
		env.Runtime = "native"
	}
	enrichEnvFromInterfaces(env, ifaces)
	return env
}

func enrichEnvFromInterfaces(env *model.EnvironmentContext, ifaces []model.InterfaceItem) {
	if len(ifaces) == 0 {
		return
	}
	var protoText strings.Builder
	for _, it := range ifaces {
		protoText.WriteString(strings.ToLower(it.Protocol + " " + it.Kind + " " + it.Name + " " + strings.Join(it.Subtypes, " ")))
		protoText.WriteByte(' ')

		if env.TLSEnabled == nil && (strings.Contains(strings.ToLower(it.Kind), "http") || strings.Contains(strings.ToLower(it.Kind), "socket") || it.Protocol != "") {
			tls := it.TLS
			env.TLSEnabled = &tls
			if !tls {
				env.ContextNotes = append(env.ContextNotes, fmt.Sprintf("Cleartext transport on %s (TLS disabled)", it.UID))
			} else {
				env.ContextNotes = append(env.ContextNotes, fmt.Sprintf("TLS enabled on %s", it.UID))
			}
		}
		if it.Spec != nil && it.Spec.HTTP != nil {
			auth := it.Spec.HTTP.Auth.Required
			for _, r := range it.Spec.HTTP.Routes {
				if r.Auth.Required {
					auth = true
				}
			}
			env.AuthRequired = &auth
			if auth {
				env.ContextNotes = append(env.ContextNotes, "Authentication required on HTTP route")
			} else {
				env.ContextNotes = append(env.ContextNotes, "Unauthenticated HTTP route exposed")
			}
		}
	}

	pt := protoText.String()
	for _, prof := range protocolProfiles {
		for _, kw := range prof.MatchKeywords {
			if containsWordToken(pt, kw) {
				env.Protocol = prof.Name
				break
			}
		}
		if env.Protocol != "" {
			break
		}
	}
	if env.Protocol == "" && strings.Contains(pt, "http") {
		if env.TLSEnabled != nil && *env.TLSEnabled {
			env.Protocol = "https"
		} else {
			env.Protocol = "http"
		}
	}
	if env.Protocol != "" {
		env.ContextNotes = append(env.ContextNotes, "Protocol profile: "+strings.ToUpper(env.Protocol))
	}
}

func applyEnvScoreAdjustment(score float64, env *model.EnvironmentContext) float64 {
	if env == nil {
		return score
	}
	if env.AuthRequired != nil {
		if !*env.AuthRequired {
			score += 0.5
		} else {
			score -= 0.5
		}
	}
	if env.TLSEnabled != nil && !*env.TLSEnabled {
		score += 0.5
	}
	if score > 10.0 {
		score = 10.0
	}
	if score < 0.5 {
		score = 0.5
	}
	return score
}

func envTailoredProbeTemplate(entryLabel string, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Authorized QA Verification Template (%s | runtime=%s", entry.CWE, env.Runtime)
	if env.Framework != "" {
		fmt.Fprintf(&b, " framework=%s", env.Framework)
	}
	if env.Protocol != "" {
		fmt.Fprintf(&b, " protocol=%s", env.Protocol)
	}
	b.WriteString(")\n")

	switch env.Runtime {
	case "android":
		b.WriteString("# Android IPC / WebView / SQLite verification:\n")
		b.WriteString("adb shell am start -n <pkg>/<activity> --es input \"<BOUNDARY_PROBE>\"\n")
		return b.String()
	case "browser-dom":
		b.WriteString("# Browser DOM / URL fragment verification:\n")
		fmt.Fprintf(&b, "# Open target page with fragment/query boundary marker and inspect DOM sink (%s)\n", entryLabel)
		return b.String()
	case "native":
		b.WriteString("# Native C/C++ ASan/UBSan verification:\n")
		b.WriteString("# Compile with -fsanitize=address,undefined and feed boundary input to target parser\n")
		return b.String()
	}

	if prof, ok := lookupProtocolProfile(env.Protocol); ok && prof.ProbeSnippet != "" {
		b.WriteString(prof.ProbeSnippet)
		return b.String()
	}

	if len(ifaces) > 0 && ifaces[0].Spec != nil && ifaces[0].Spec.HTTP != nil && len(ifaces[0].Spec.HTTP.Routes) > 0 {
		r := ifaces[0].Spec.HTTP.Routes[0]
		method := strings.ToUpper(firstNonEmpty(r.Method, "GET"))
		path := firstNonEmpty(r.Path, "/")
		scheme := "http"
		if env.TLSEnabled != nil && *env.TLSEnabled {
			scheme = "https"
		}
		authHdr := ""
		if env.AuthRequired != nil && *env.AuthRequired {
			authHdr = ` -H "Authorization: Bearer <QA_SESSION_TOKEN>"`
		}
		fmt.Fprintf(&b, "curl -i -X %s \"%s://127.0.0.1:8080%s\"%s -H \"X-Test-Probe: %s\"\n",
			method, scheme, path, authHdr, entry.CWE)
	} else {
		fmt.Fprintf(&b, "# Target: %s | Probe: %s\n", entryLabel, firstOrDefault(entry.ProbeVectors, "boundary probe"))
	}
	return b.String()
}

func envTailoredFuzz(entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) (surface string, mutators, seeds, oracles []string, harness string) {
	surface = firstNonEmpty(entry.FuzzSurface, "input-boundary")
	mutators = append([]string(nil), entry.FuzzMutators...)
	seeds = append([]string(nil), entry.FuzzSeeds...)
	oracles = append([]string(nil), entry.FuzzOracles...)

	if prof, ok := lookupProtocolProfile(env.Protocol); ok {
		if prof.FuzzSurface != "" {
			surface = prof.FuzzSurface
		}
		mutators = append(mutators, prof.Mutators...)
		seeds = append(seeds, prof.Seeds...)
	}

	if env.Runtime == "native" {
		harness = fmt.Sprintf(`// Authorized libFuzzer Harness Draft (%s / %s)
#include <stddef.h>
#include <stdint.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Feed mutated %s buffer (size bytes) into target parser under ASan/UBSan
    return 0;
}
`, entry.CWE, surface, surface)
	} else {
		harness = fmt.Sprintf(`# Authorized Fuzzing Harness Draft (%s / %s / runtime=%s)
SEEDS = %q
def mutate(seed: bytes, step: int) -> bytes:
    if step %% 3 == 0:
        return seed * (1 << min(step %% 8, 6))  # length ramp
    if step %% 3 == 1:
        return seed + b"'\x00%%s"              # delimiter/null/format probe
    return seed[::-1]
`, entry.CWE, surface, env.Runtime, seeds)
	}
	return surface, mutators, seeds, oracles, harness
}
