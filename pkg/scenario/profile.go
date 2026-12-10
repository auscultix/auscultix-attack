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
	Tools         []model.ToolPlaybook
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
		Tools: []model.ToolPlaybook{
			{
				Tool: "mosquitto_sub / mosquitto_pub", License: "EPL-2.0", Purpose: "MQTT 브로커 인증·토픽 ACL 및 와일드카드 구독 검증",
				Methods: []model.ToolCommand{
					{Method: "익명 전체 토픽('#') 구독 가능 여부 확인", Command: "mosquitto_sub -h <TARGET> -p 1883 -t '#' -v -C 5"},
					{Method: "TLS(8883) 인증서 검증 포함 발행 테스트", Command: "mosquitto_pub -h <TARGET> -p 8883 --cafile ca.crt -t 'test/probe' -m 'check'"},
				},
			},
		},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "modbus", MatchKeywords: []string{"modbus"}, FuzzSurface: "modbus-pdu",
		Mutators:     []string{"function-code-sweep", "register-count-boundary", "unit-id-mutate"},
		Seeds:        []string{`\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01`},
		ProbeSnippet: "# Modbus TCP boundary probe: Function Code 0x03/0x10 register boundary check\n",
		Tools: []model.ToolPlaybook{
			{
				Tool: "mbpoll", License: "GPL-3.0", Purpose: "Modbus TCP/RTU 레지스터 읽기 및 Unit ID 응답 확인",
				Methods: []model.ToolCommand{
					{Method: "Holding Register(FC 03) 읽기 점검", Command: "mbpoll -m tcp -a 1 -r 1 -c 10 -t 4 <TARGET>"},
					{Method: "Input Register(FC 04) 경계 범위 확인", Command: "mbpoll -m tcp -a 1 -r 1 -c 5 -t 3:int <TARGET>"},
				},
			},
		},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "grpc", MatchKeywords: []string{"grpc"}, FuzzSurface: "grpc-protobuf",
		Mutators: []string{"varint-overflow", "wire-type-mismatch", "nested-message-depth"},
		Seeds:    []string{`\x08\x96\x01`, `\x12\x04test`},
		Tools: []model.ToolPlaybook{
			{
				Tool: "grpcurl", License: "MIT", Purpose: "gRPC 리플렉션 노출 및 서비스 메서드 호출 검증",
				Methods: []model.ToolCommand{
					{Method: "서버 리플렉션 활성화 및 서비스 목록 조회", Command: "grpcurl -plaintext <TARGET>:<PORT> list"},
					{Method: "TLS 환경에서 특정 메서드 스키마/응답 확인", Command: "grpcurl -d '{\"id\":\"1\"}' <TARGET>:<PORT> <SERVICE>/<METHOD>"},
				},
			},
		},
	})
	RegisterProtocolProfile(ProtocolProfile{
		Name: "websocket", MatchKeywords: []string{"websocket"}, FuzzSurface: "websocket-frame",
		Mutators: []string{"opcode-reserved-mutate", "mask-bit-flip", "fragmented-payload"},
		Seeds:    []string{`\x81\x84\x00\x00\x00\x00test`},
		Tools: []model.ToolPlaybook{
			{
				Tool: "websocat", License: "MIT", Purpose: "WebSocket 핸드셰이크·Origin 검증 및 프레임 응답 확인",
				Methods: []model.ToolCommand{
					{Method: "기본 WebSocket 연결 및 메시지 왕복 확인", Command: "websocat ws://<TARGET>:<PORT>/<PATH>"},
					{Method: "Origin 헤더 변조 시 거부 여부 확인", Command: "websocat -H='Origin: https://untrusted.example' wss://<TARGET>:<PORT>/<PATH>"},
				},
			},
		},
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

// RegisterProtocolProfileRules registers external ProtocolProfileRule definitions loaded via -rules/-pack.
func RegisterProtocolProfileRules(rules []kb.ProtocolProfileRule) {
	for _, r := range rules {
		RegisterProtocolProfile(ProtocolProfile{
			Name:          r.Name,
			MatchKeywords: r.MatchKeywords,
			FuzzSurface:   r.FuzzSurface,
			Mutators:      r.Mutators,
			Seeds:         r.Seeds,
			ProbeSnippet:  r.ProbeSnippet,
			Tools:         r.Tools,
		})
	}
}

func buildToolPlaybooks(entry kb.KnowledgeEntry, ifaces []model.InterfaceItem, env *model.EnvironmentContext) []model.ToolPlaybook {
	var out []model.ToolPlaybook
	seen := map[string]bool{}
	add := func(tp model.ToolPlaybook) {
		if tp.Tool == "" || len(tp.Methods) == 0 || seen[tp.Tool] {
			return
		}
		seen[tp.Tool] = true
		out = append(out, tp)
	}

	// 1. Custom/KB-defined tool playbooks take highest precedence.
	for _, tp := range entry.Tools {
		add(tp)
	}

	// 2. Protocol-specific open-source tools from ProtocolProfile registry.
	if env != nil && env.Protocol != "" {
		if prof, ok := lookupProtocolProfile(env.Protocol); ok {
			for _, tp := range prof.Tools {
				add(tp)
			}
		}
	}

	cwe := kb.NormalizeCWE(entry.CWE)
	hasNetIface := len(ifaces) > 0 || (env != nil && (env.Protocol != "" || env.Runtime == "web-backend"))

	// 3. Network / Port / Service Discovery playbooks (multiple methods per open-source tool).
	if hasNetIface || cwe == "CWE-918" || cwe == "CWE-284" || cwe == "CWE-306" {
		add(model.ToolPlaybook{
			Tool:    "nmap",
			License: "GPL-2.0",
			Purpose: "포트 노출·서비스 버전 및 안전 스크립트 기반 설정 점검",
			Methods: []model.ToolCommand{
				{Method: "TCP SYN + 서비스/버전 탐지", Command: "nmap -sS -sV -Pn -p <PORTS> <TARGET>", Notes: "기본 서비스 배너와 버전 식별"},
				{Method: "전체 TCP 포트 + 기본 안전 스크립트(-sC)", Command: "nmap -p- -sV -sC <TARGET>", Notes: "비표준 포트에 열린 서비스까지 전수 확인"},
				{Method: "UDP 주요 포트 스캔", Command: "nmap -sU --top-ports 100 <TARGET>", Notes: "SNMP/DNS/CoAP 등 UDP 기반 인터페이스 점검"},
				{Method: "NSE 안전/취약점 점검 스크립트", Command: "nmap --script \"safe or vuln\" -p <PORTS> <TARGET>", Notes: "알려진 노출 설정 및 배너 검증"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "rustscan",
			License: "GPL-3.0",
			Purpose: "고속 포트 탐색 후 nmap 서비스 식별 연계",
			Methods: []model.ToolCommand{
				{Method: "전체 포트 고속 탐색 + nmap 연계", Command: "rustscan -a <TARGET> --ulimit 5000 -- -sV -sC"},
				{Method: "지정 범위 빠른 포트 확인", Command: "rustscan -a <TARGET> -r 1-65535 --scripts none"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "masscan",
			License: "AGPL-3.0",
			Purpose: "대역폭 제한 기반 대규모/전역 포트 노출 확인",
			Methods: []model.ToolCommand{
				{Method: "속도 제한 전체 포트 스캔", Command: "masscan <TARGET> -p0-65535 --rate=1000"},
				{Method: "주요 서비스 포트 배너 확인", Command: "masscan <TARGET> -p21,22,80,443,1883,502,8080,8443 --banners"},
			},
		})
	}

	// 4. Web / API verification playbooks.
	if env != nil && (env.Runtime == "web-backend" || env.Runtime == "browser-dom" || env.Protocol == "http" || env.Protocol == "https") {
		add(model.ToolPlaybook{
			Tool:    "curl",
			License: "MIT/curl",
			Purpose: "HTTP 엔드포인트 응답·헤더·인증·경계 입력 반응 확인",
			Methods: []model.ToolCommand{
				{Method: "요청/응답 헤더 및 상태코드 확인", Command: "curl -i -sS \"<URL>\""},
				{Method: "허용 HTTP 메서드(OPTIONS) 확인", Command: "curl -i -sS -X OPTIONS \"<URL>\""},
				{Method: "JSON 본문 경계값 입력 비교", Command: "curl -i -sS -X POST -H \"Content-Type: application/json\" -d '{\"<FIELD>\":\"<BOUNDARY_VAL>\"}' \"<URL>\""},
				{Method: "인증 헤더 제거 시 접근 제어 비교", Command: "curl -i -sS -H \"Authorization: \" \"<URL>\""},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "httpx",
			License: "MIT",
			Purpose: "웹 엔드포인트 상태·제목·기술 스택 일괄 식별",
			Methods: []model.ToolCommand{
				{Method: "단일 URL 상태·제목·기술 스택 확인", Command: "httpx -u \"<URL>\" -status-code -title -tech-detect"},
				{Method: "경로 목록 기반 응답 코드 필터링", Command: "httpx -l urls.txt -mc 200,401,403,500"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "ffuf",
			License: "MIT",
			Purpose: "숨겨진 엔드포인트·메서드·파라미터 탐색",
			Methods: []model.ToolCommand{
				{Method: "경로 및 엔드포인트 열거", Command: "ffuf -u \"<URL>/FUZZ\" -w wordlist.txt -mc 200,301,401,403"},
				{Method: "허용 HTTP 메서드 퍼징", Command: "ffuf -X FUZZ -u \"<URL>\" -w methods.txt -mc all -fc 405"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "nuclei",
			License: "MIT",
			Purpose: "오픈소스 템플릿 기반 웹 설정·노출 점검",
			Methods: []model.ToolCommand{
				{Method: "노출·설정 오류 템플릿 점검", Command: "nuclei -u \"<URL>\" -tags misconfig,exposure,cve"},
				{Method: "고위험 템플릿 필터 점검", Command: "nuclei -u \"<URL>\" -severity medium,high,critical -nc"},
			},
		})
	}

	// 5. TLS / Crypto verification playbooks.
	if cwe == "CWE-295" || cwe == "CWE-327" || cwe == "CWE-347" || (env != nil && (env.Protocol == "https" || (env.TLSEnabled != nil && !*env.TLSEnabled))) {
		add(model.ToolPlaybook{
			Tool:    "testssl.sh",
			License: "GPL-2.0",
			Purpose: "TLS 프로토콜 버전·암호 스위트·인증서 체인 검증",
			Methods: []model.ToolCommand{
				{Method: "빠른 전체 TLS/암호 스위트 점검", Command: "testssl.sh --fast <TARGET>:<PORT>"},
				{Method: "취약 프로토콜·인증서 집중 확인", Command: "testssl.sh -p -S -U <TARGET>:<PORT>"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "openssl",
			License: "Apache-2.0",
			Purpose: "TLS 핸드셰이크 및 인증서 유효성 직접 확인",
			Methods: []model.ToolCommand{
				{Method: "인증서 체인 및 만료일 확인", Command: "openssl s_client -connect <TARGET>:<PORT> -showcerts"},
				{Method: "구버전 TLS 1.1 허용 여부 확인", Command: "openssl s_client -connect <TARGET>:<PORT> -tls1_1"},
			},
		})
	}

	// 6. Android verification playbooks.
	if env != nil && env.Runtime == "android" {
		add(model.ToolPlaybook{
			Tool:    "adb",
			License: "Apache-2.0",
			Purpose: "Android 컴포넌트 노출 및 런타임 로그 민감정보 점검",
			Methods: []model.ToolCommand{
				{Method: "exported 컴포넌트 및 인텐트 필터 확인", Command: "adb shell dumpsys package <PKG>"},
				{Method: "logcat 민감정보 출력 모니터링", Command: "adb logcat -d | grep -iE \"token|password|secret\""},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "jadx",
			License: "Apache-2.0",
			Purpose: "APK 디컴파일 및 Manifest/WebView 설정 검토",
			Methods: []model.ToolCommand{
				{Method: "APK 소스/리소스 디컴파일", Command: "jadx -d out/ <APP.apk>"},
				{Method: "CLI 기반 클래스/메서드 검색", Command: "jadx --no-res -d out/ <APP.apk>"},
			},
		})
	}

	// 7. Native / Memory safety fuzzing playbooks.
	if (env != nil && env.Runtime == "native") || cwe == "CWE-120" || cwe == "CWE-787" || cwe == "CWE-416" || cwe == "CWE-190" {
		add(model.ToolPlaybook{
			Tool:    "afl-fuzz",
			License: "Apache-2.0",
			Purpose: "커버리지 기반 경계 입력 퍼징 및 크래시 재현",
			Methods: []model.ToolCommand{
				{Method: "파일 입력 대상 커버리지 퍼징", Command: "afl-fuzz -i seeds/ -o findings/ -- ./<TARGET_BIN> @@"},
				{Method: "표준입력(stdin) 대상 퍼징", Command: "afl-fuzz -i seeds/ -o findings/ -- ./<TARGET_BIN>"},
			},
		})
		add(model.ToolPlaybook{
			Tool:    "radamsa",
			License: "MIT",
			Purpose: "정상 샘플 기반 경계·형식 변이 테스트 케이스 생성",
			Methods: []model.ToolCommand{
				{Method: "시드 파일 기반 변이 입력 100건 생성", Command: "radamsa -n 100 seed.bin -o fuzz_%n.bin"},
				{Method: "표준출력 파이프 기반 단발 변이 검증", Command: "cat seed.bin | radamsa | ./<TARGET_BIN>"},
			},
		})
	}

	return out
}
