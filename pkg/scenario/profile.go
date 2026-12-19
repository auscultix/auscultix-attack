package scenario

import (
	"fmt"
	"slices"
	"strings"

	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
)

func lookupProtocolProfile(knowledge *kb.KnowledgeBase, name string) (kb.ProtocolProfileRule, bool) {
	for _, p := range knowledge.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return kb.ProtocolProfileRule{}, false
}

// startsWord finds text at the start of a word: gin. is not in plugin.
func startsWord(haystack, text string) bool {
	for at := 0; ; {
		i := strings.Index(haystack[at:], text)
		if i < 0 {
			return false
		}
		if at += i; at == 0 || !isIdentByte(text[0]) || !isIdentByte(haystack[at-1]) {
			return true
		}
		at++
	}
}

func inferSASTEnvironment(knowledge *kb.KnowledgeBase, f model.SASTFinding, ifaces []model.InterfaceItem, guess bool) *model.EnvironmentContext {
	lang := strings.ToLower(strings.TrimSpace(f.Language))
	env := &model.EnvironmentContext{Language: lang, Runtime: "web-backend"}

	blob := strings.ToLower(f.RuleID + " " + f.Snippet + " ")
	for _, tp := range f.TaintPath {
		blob += strings.ToLower(tp.Code) + " "
	}
	// The message of a rule names sinks of many frameworks; only a word for any language counts there, such as android.
	message := strings.ToLower(f.Message)
	for _, e := range knowledge.Environments {
		if len(e.Ecosystems) > 0 {
			continue // ecosystem entries map SCA package types to runtimes, not source findings
		}
		if (len(e.Languages) == 0 || slices.Contains(e.Languages, lang)) &&
			(len(e.Contains) == 0 || slices.ContainsFunc(e.Contains, func(c string) bool {
				return c != "" && (startsWord(blob, c) || len(e.Languages) == 0 && startsWord(message, c))
			})) {
			env.Runtime, env.Framework = e.Runtime, e.Framework
			if e.Note != "" {
				env.ContextNotes = append(env.ContextNotes, e.Note)
			}
			break
		}
	}
	enrichEnvFromInterfaces(knowledge, env, ifaces, guess)
	return env
}

func inferSCAEnvironment(knowledge *kb.KnowledgeBase, m model.VulnMatch, ifaces []model.InterfaceItem) *model.EnvironmentContext {
	env := &model.EnvironmentContext{
		Runtime:   "library", // default when the pack maps no runtime for this package type
		Framework: m.PackageType,
	}
	pkgType := strings.ToLower(m.PackageType)
	for _, e := range knowledge.Environments {
		if slices.ContainsFunc(e.Ecosystems, func(x string) bool { return strings.ToLower(x) == pkgType }) {
			env.Runtime = e.Runtime
			if e.Framework != "" {
				env.Framework = e.Framework
			}
			break
		}
	}
	enrichEnvFromInterfaces(knowledge, env, ifaces, false)
	return env
}

// enrichEnvFromInterfaces adds protocol, TLS and login from the linked interfaces. Of a guess only the protocol is used.
func enrichEnvFromInterfaces(knowledge *kb.KnowledgeBase, env *model.EnvironmentContext, ifaces []model.InterfaceItem, guess bool) {
	if len(ifaces) == 0 {
		return
	}
	for _, it := range ifaces {
		if guess {
			break
		}
		if env.TLSEnabled == nil && it.TLS != nil {
			tls := *it.TLS
			env.TLSEnabled = &tls
			if tls {
				env.ContextNotes = append(env.ContextNotes, fmt.Sprintf("TLS enabled on %s", it.UID))
			} else {
				env.ContextNotes = append(env.ContextNotes, fmt.Sprintf("Cleartext transport on %s (TLS disabled)", it.UID))
			}
		}
		if it.Spec == nil || it.Spec.HTTP == nil || !isInbound(it) {
			continue
		}
		known, auth := it.Spec.HTTP.Auth.Known, it.Spec.HTTP.Auth.Required
		for _, r := range it.Spec.HTTP.Routes {
			known = known || r.Auth.Known
			auth = auth || r.Auth.Required
		}
		if known && (env.AuthRequired == nil || !auth) {
			env.AuthRequired = &auth
		}
	}
	if env.AuthRequired != nil {
		if *env.AuthRequired {
			env.ContextNotes = append(env.ContextNotes, "Authentication required on HTTP route")
		} else {
			env.ContextNotes = append(env.ContextNotes, "Unauthenticated HTTP route exposed")
		}
	}

	env.Protocol = protocolOf(knowledge, ifaces)
	if env.Protocol == "" && slices.ContainsFunc(ifaces, func(it model.InterfaceItem) bool {
		return strings.Contains(strings.ToLower(it.Protocol+" "+it.Kind+" "+strings.Join(it.Subtypes, " ")), "http")
	}) {
		env.Protocol = "http"
		if env.TLSEnabled != nil && *env.TLSEnabled {
			env.Protocol = "https"
		}
	}
	if env.Protocol != "" {
		env.ContextNotes = append(env.ContextNotes, "Protocol profile: "+strings.ToUpper(env.Protocol))
	}
}

// protocolOf looks at what the interfaces say about their protocol before it looks at their names.
func protocolOf(knowledge *kb.KnowledgeBase, ifaces []model.InterfaceItem) string {
	for _, text := range []func(model.InterfaceItem) string{
		func(it model.InterfaceItem) string { return it.Protocol },
		func(it model.InterfaceItem) string { return strings.Join(it.Subtypes, " ") },
		func(it model.InterfaceItem) string { return it.Kind + " " + it.Name },
	} {
		for _, it := range ifaces {
			low := strings.ToLower(text(it))
			for _, p := range knowledge.Profiles {
				if slices.ContainsFunc(p.MatchKeywords, func(kw string) bool { return containsWordToken(low, strings.ToLower(kw)) }) {
					return p.Name
				}
			}
		}
	}
	return ""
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

func envTailoredProbeTemplate(knowledge *kb.KnowledgeBase, entryLabel string, r *model.HTTPRoute, entry kb.KnowledgeEntry, env *model.EnvironmentContext) string {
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

	if prof, ok := lookupProtocolProfile(knowledge, env.Protocol); ok && prof.ProbeSnippet != "" {
		b.WriteString(prof.ProbeSnippet)
		return b.String()
	}

	if r != nil {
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

func envTailoredFuzz(knowledge *kb.KnowledgeBase, entry kb.KnowledgeEntry, env *model.EnvironmentContext) (surface string, mutators, seeds, oracles []string, harness string) {
	surface = firstNonEmpty(entry.FuzzSurface, "input-boundary")
	mutators = append([]string(nil), entry.FuzzMutators...)
	seeds = append([]string(nil), entry.FuzzSeeds...)
	oracles = append([]string(nil), entry.FuzzOracles...)

	if prof, ok := lookupProtocolProfile(knowledge, env.Protocol); ok {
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

// buildToolPlaybooks lists the tools of the weakness, then those of the protocol, then those whose conditions fit.
func buildToolPlaybooks(knowledge *kb.KnowledgeBase, entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) []model.ToolPlaybook {
	var out []model.ToolPlaybook
	seen := map[string]bool{}
	add := func(tp model.ToolPlaybook) {
		if tp.Tool == "" || len(tp.Methods) == 0 || seen[tp.Tool] || knowledge.ToolRemoved(tp.Tool) {
			return
		}
		seen[tp.Tool] = true
		out = append(out, tp)
	}
	for _, tp := range entry.Tools {
		add(tp)
	}
	if prof, ok := lookupProtocolProfile(knowledge, env.Protocol); ok {
		for _, tp := range prof.Tools {
			add(tp)
		}
	}
	runtime := env.Runtime
	if env.Language == "" && len(ifaces) == 0 {
		runtime = "" // a component that is not linked to anything: there is no address to check
	}
	network := runtime == "web-backend" && len(ifaces) == 0 || slices.ContainsFunc(ifaces, isNetwork)
	cleartext := env.TLSEnabled != nil && !*env.TLSEnabled
	for _, t := range knowledge.Tools {
		w := t.When
		if w.Network && network || w.Cleartext && cleartext || slices.Contains(w.Runtimes, runtime) ||
			env.Protocol != "" && slices.Contains(w.Protocols, env.Protocol) ||
			slices.ContainsFunc(w.CWEs, func(c string) bool { return kb.NormalizeCWE(c) == entry.CWE }) {
			add(t.ToolPlaybook)
		}
	}
	return out
}
