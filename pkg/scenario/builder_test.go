package scenario

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"auscultix-attack/pkg/kb"
	"auscultix-attack/pkg/model"
)

func TestBuildScenarios_SAST_SBOM_IfaceCorrelation(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "sonar-long-function:app.js:1", RuleID: "sonar-long-function", Type: "CODE_SMELL", Severity: "LOW",
					File: "app.js", Line: 1,
				},
				{
					ID: "js-sqli-taint:routes/orders.js:42", RuleID: "js-sqli-taint", Type: "VULNERABILITY", Severity: "CRITICAL",
					Language: "javascript", File: "routes/orders.js", Line: 42, Function: "searchOrders", CWE: "CWE-89",
					TaintPath: []model.TaintStep{
						{Line: 39, Code: "const q = req.query.q;", Kind: "source"},
						{Line: 42, Code: "db.query('SELECT * FROM orders WHERE name = ' + q);", Kind: "sink"},
					},
				},
				{
					ID: "cpp-strcpy:src/parser.c:88", RuleID: "cpp-strcpy", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "c", File: "src/parser.c", Line: 88, Function: "parseFrame", CWE: "CWE-120",
				},
			},
		},
		SBOM: &model.ScanReport{
			Matches: []model.VulnMatch{
				{
					PackageID: "pkg-1", PackageName: "evil-lib", PackageVersion: "1.0.0",
					VulnID: "MAL-2026-1001", Severity: "CRITICAL", IsKEV: true,
				},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{
					UID: "IF-http-1", Kind: "http-server", Name: "Express API", File: "routes/orders.js",
					Spec: &model.InterfaceSpec{
						HTTP: &model.HTTPSpec{Routes: []model.HTTPRoute{{Method: "GET", Path: "/api/orders"}}},
					},
				},
				{
					UID: "IF-serial-1", Kind: "serial", Name: "DeviceUART", Protocol: "UART", File: "src/parser.c",
					Spec: &model.InterfaceSpec{
						Frame: &model.FrameSpec{Sync: model.FlexTextList{"0xAA55"}, Lengths: model.FlexTextList{"len_u16"}, Checksum: model.FlexTextList{"crc16"}},
					},
				},
			},
		},
	}

	scenarios, sum := Build(bundle, knowledge, BuildOptions{IncludeDrafts: true})
	if sum.Total != 3 {
		t.Fatalf("expected 3 security scenarios (skipping CODE_SMELL), got %d", sum.Total)
	}
	if sum.Reachable != 2 {
		t.Errorf("expected 2 reachable SAST scenarios (unlinked SCA should not be reachable), got %d", sum.Reachable)
	}
	if sum.CAPECCount < 3 || sum.ATTACKCount < 3 {
		t.Errorf("expected >=3 CAPEC and ATT&CK mappings, got CAPEC=%d ATT&CK=%d", sum.CAPECCount, sum.ATTACKCount)
	}

	var gotSQLi, gotBuf, gotMal bool
	for _, sc := range scenarios {
		if sc.SourceID == "js-sqli-taint" {
			gotSQLi = true
			if !sc.Reachable || len(sc.InterfaceUIDs) == 0 || sc.InterfaceUIDs[0] != "IF-http-1" {
				t.Errorf("SQLi scenario should link IF-http-1, got %+v", sc.InterfaceUIDs)
			}
			if sc.CAPEC[0].ID != "CAPEC-66" || sc.ATTACK[0].TechniqueID != "T1190" {
				t.Errorf("unexpected SQLi CAPEC/ATT&CK: %+v / %+v", sc.CAPEC, sc.ATTACK)
			}
			if sc.Penetration == nil || !strings.Contains(sc.Penetration.ProbeTemplate, "/api/orders") {
				t.Errorf("expected penetration probe template with /api/orders")
			}
			if !strings.Contains(sc.Mermaid, "flowchart LR") || !strings.Contains(sc.Mermaid, "CAPEC-66") {
				t.Errorf("expected mermaid diagram with CAPEC-66, got %s", sc.Mermaid)
			}
		}
		if sc.SourceID == "cpp-strcpy" {
			gotBuf = true
			if sc.Fuzz == nil || sc.Fuzz.TargetSurface != "binary-frame" {
				t.Errorf("expected binary-frame fuzz spec for CWE-120 + IF-serial-1, got %+v", sc.Fuzz)
			}
			joined := strings.Join(sc.Fuzz.Mutators, ",")
			if !strings.Contains(joined, "preserve-sync(0xAA55)") || !strings.Contains(joined, "recalculate-checksum(crc16)") {
				t.Errorf("expected frame-aware fuzz mutators, got %v", sc.Fuzz.Mutators)
			}
		}
		if sc.SourceID == "MAL-2026-1001" {
			gotMal = true
			if sc.Priority != "CRITICAL" || sc.ATTACK[0].TechniqueID != "T1195.002" {
				t.Errorf("expected CRITICAL + T1195.002 for MAL-*, got %s / %+v", sc.Priority, sc.ATTACK)
			}
		}
	}
	if !gotSQLi || !gotBuf || !gotMal {
		t.Errorf("missing expected scenarios: sqli=%v buf=%v mal=%v", gotSQLi, gotBuf, gotMal)
	}

	// Without -include-drafts, the active-command surfaces (tool playbook shell commands and the
	// probe template) must stay empty; only the descriptive fields are produced by default.
	plain, _ := Build(bundle, knowledge, BuildOptions{IncludeDrafts: false})
	for _, sc := range plain {
		if sc.Penetration == nil {
			continue
		}
		if len(sc.Penetration.Tools) != 0 {
			t.Errorf("scenario %s: tool playbooks must be gated by -include-drafts, got %d", sc.SourceID, len(sc.Penetration.Tools))
		}
		if sc.Penetration.ProbeTemplate != "" {
			t.Errorf("scenario %s: probe template must be gated by -include-drafts", sc.SourceID)
		}
	}
}

func TestLoadPackWithSHA256(t *testing.T) {
	dir := t.TempDir()
	rulesJSON := `[{"cwe":"CWE-999","name":"Custom Test","category":"penetration","capec":[{"id":"CAPEC-1","name":"Test"}],"attack":[{"techniqueId":"T1000","techniqueName":"TestTech","tactic":"Execution"}],"probeVectors":["test"],"expectedOracles":["oracle"]}]`
	if err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(rulesJSON), 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(rulesJSON))
	manifest := `{"kind":"attack","schema":1,"version":"2026.12.10.1","files":{"custom.json":"` + hex.EncodeToString(sum[:]) + `"}}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}

	k, err := kb.Load(dir)
	if err != nil {
		t.Fatalf("kb.Load failed: %v", err)
	}
	if k.PackVersion != "2026.12.10.1" {
		t.Errorf("expected packVersion 2026.12.10.1, got %s", k.PackVersion)
	}
	e := k.Lookup("CWE-999", "", "")
	if len(e.CAPEC) == 0 || e.CAPEC[0].ID != "CAPEC-1" {
		t.Errorf("expected custom CWE-999 CAPEC-1, got %+v", e)
	}
}

var yes, no = true, false

func TestEnvironmentDifferentiation_SameCWE_DifferentEnv(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "sqli-express", RuleID: "js-sqli-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "javascript", File: "routes/public.js", Line: 10, Function: "list", CWE: "CWE-89",
					TaintPath: []model.TaintStep{{Line: 9, Code: "const q = req.query.q;", Kind: "source"}},
				},
				{
					ID: "sqli-spring", RuleID: "java-sqli-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "java", File: "AdminCtrl.java", Line: 25, Function: "findAdmin", CWE: "CWE-89",
					TaintPath: []model.TaintStep{{Line: 22, Code: "@RequestParam String q", Kind: "source"}},
				},
				{
					ID: "sqli-android", RuleID: "java-sqli-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "kotlin", File: "Repo.kt", Line: 15, Function: "unsafeQuery", CWE: "CWE-89",
					Snippet:   `db.rawQuery("SELECT * FROM users WHERE id = '$id'", null)`,
					TaintPath: []model.TaintStep{{Line: 14, Code: `val id = intent.getStringExtra("id")`, Kind: "source"}},
				},
				{
					ID: "hl7-buf", RuleID: "cpp-strcpy", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "cpp", File: "hl7_recv.cpp", Line: 40, Function: "onMsg", CWE: "CWE-120",
				},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{
					UID: "IF-http-pub", Kind: "http-server", Name: "PublicHTTP", File: "routes/public.js", TLS: &no,
					Spec: &model.InterfaceSpec{HTTP: &model.HTTPSpec{Auth: model.FlexAuth{Known: true}, Routes: []model.HTTPRoute{{Method: "GET", Path: "/public"}}}},
				},
				{
					UID: "IF-https-adm", Kind: "http-server", Name: "AdminHTTPS", File: "AdminCtrl.java", TLS: &yes,
					Spec: &model.InterfaceSpec{HTTP: &model.HTTPSpec{Auth: model.FlexAuth{Known: true, Required: true}, Routes: []model.HTTPRoute{{Method: "POST", Path: "/admin/find", Auth: model.FlexAuth{Known: true, Required: true}}}}},
				},
				{
					UID: "IF-sock-hl7", Kind: "socket", Name: "HL7Listener", Protocol: "HL7", File: "hl7_recv.cpp",
				},
			},
		},
	}

	scenarios, _ := Build(bundle, knowledge, BuildOptions{IncludeDrafts: true})
	byFile := map[string]model.AttackScenario{}
	for _, sc := range scenarios {
		byFile[sc.File] = sc
	}

	exp := byFile["routes/public.js"]
	spr := byFile["AdminCtrl.java"]
	and := byFile["Repo.kt"]
	hl7 := byFile["hl7_recv.cpp"]

	if exp.Environment == nil || exp.Environment.Framework != "express" || exp.Environment.Protocol != "http" {
		t.Errorf("expected express/http env, got %+v", exp.Environment)
	}
	if spr.Environment == nil || spr.Environment.Framework != "spring" || spr.Environment.Protocol != "https" {
		t.Errorf("expected spring/https env, got %+v", spr.Environment)
	}
	if exp.Score <= spr.Score {
		t.Errorf("expected unauth cleartext express score (%.1f) > auth TLS spring score (%.1f)", exp.Score, spr.Score)
	}
	if !strings.Contains(spr.Penetration.ProbeTemplate, "Authorization: Bearer") {
		t.Errorf("expected auth header in spring probe template, got %s", spr.Penetration.ProbeTemplate)
	}
	if and.Environment == nil || and.Environment.Runtime != "android" || !strings.Contains(and.Penetration.ProbeTemplate, "adb shell am start") {
		t.Errorf("expected android runtime + adb probe for Repo.kt, got %+v / %s", and.Environment, and.Penetration.ProbeTemplate)
	}
	if hl7.Fuzz == nil || hl7.Fuzz.TargetSurface != "hl7-mllp" || !strings.Contains(hl7.Fuzz.HarnessDraft, "LLVMFuzzerTestOneInput") {
		t.Errorf("expected hl7-mllp + libFuzzer harness for hl7_recv.cpp, got %+v", hl7.Fuzz)
	}
}

func TestBatch2_B44ToB52(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}

	rawIface, err := os.ReadFile(filepath.Join("testdata", "iface.json"))
	if err != nil {
		t.Fatalf("read testdata/iface.json: %v", err)
	}
	var ifaceRep model.IfaceReport
	if err := json.Unmarshal(rawIface, &ifaceRep); err != nil {
		t.Fatalf("B-44 failed: unmarshal real iface.json: %v", err)
	}
	if len(ifaceRep.Interfaces) == 0 {
		t.Fatal("B-44 failed: expected interfaces in iface.json")
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "java-1", RuleID: "java-sqli-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "java", File: "java/UserController.java", Line: 55, Function: "doGet", CWE: "CWE-89",
					TaintPath: []model.TaintStep{{Line: 48, Code: `String target = request.getParameter("url");`, Kind: "source"}},
				},
				{
					ID: "unk-cwe", RuleID: "custom-rand", Type: "VULNERABILITY", Severity: "MEDIUM",
					Language: "python", File: "rand.py", Line: 10, Function: "gen", CWE: "CWE-338",
				},
			},
		},
		SBOM: &model.ScanReport{
			Matches: []model.VulnMatch{
				{PackageID: "pkg-a-1", PackageName: "foo", PackageVersion: "1.0.0", VulnID: "CVE-2025-1", Severity: "HIGH", CWE: model.FlexStringSlice{"CWE-79"}},
				{PackageID: "pkg-a-2", PackageName: "foo", PackageVersion: "2.0.0", VulnID: "CVE-2025-1", Severity: "HIGH", CWE: model.FlexStringSlice{"CWE-79"}},
			},
		},
		Iface: &ifaceRep,
	}

	scenarios, _ := Build(bundle, knowledge) // default BuildOptions{IncludeDrafts: false}
	if len(scenarios) != 4 {
		t.Fatalf("expected 4 scenarios, got %d", len(scenarios))
	}

	ids := map[string]bool{}
	var gotJava, gotUnk, gotSCA bool
	for _, sc := range scenarios {
		if ids[sc.ID] {
			t.Errorf("B-49 failed: duplicate scenario ID %s", sc.ID)
		}
		ids[sc.ID] = true

		// B-51: drafts must be omitted by default
		if sc.Penetration != nil && sc.Penetration.ProbeTemplate != "" {
			t.Errorf("B-51 failed: ProbeTemplate should be omitted by default")
		}
		if sc.Fuzz != nil && (sc.Fuzz.HarnessDraft != "" || len(sc.Fuzz.Seeds) > 0) {
			t.Errorf("B-51 failed: HarnessDraft and Seeds should be omitted by default")
		}
		// B-52: structured StepKey and Data
		if len(sc.Steps) == 0 || sc.Steps[0].StepKey == "" || len(sc.Steps[0].Data) == 0 {
			t.Errorf("B-52 failed: expected StepKey and Data on steps, got %+v", sc.Steps)
		}

		if sc.File == "java/UserController.java" {
			gotJava = true
			if sc.Environment.Framework == "django" {
				t.Errorf("B-50 failed: Java request.getParameter misclassified as django")
			}
			if sc.LinkBasis != "same-file" || len(sc.InterfaceUIDs) == 0 {
				t.Errorf("B-44/B-48 failed: expected same-file link to UserController iface, got basis=%s uids=%v", sc.LinkBasis, sc.InterfaceUIDs)
			}
		}
		if sc.File == "rand.py" {
			gotUnk = true
			if sc.CWE != "CWE-338" || sc.MappedFrom != "CWE-20" {
				t.Errorf("B-46 failed: expected CWE=CWE-338 MappedFrom=CWE-20, got CWE=%s MappedFrom=%s", sc.CWE, sc.MappedFrom)
			}
		}
		if sc.SourceKind == "sca" {
			gotSCA = true
			if sc.LinkBasis != "none" || sc.Reachable {
				t.Errorf("B-48 failed: unlinked SCA should have LinkBasis=none and Reachable=false, got basis=%s reachable=%v", sc.LinkBasis, sc.Reachable)
			}
		}
	}
	if !gotJava || !gotUnk || !gotSCA {
		t.Errorf("missing scenario checks: java=%v unk=%v sca=%v", gotJava, gotUnk, gotSCA)
	}
}

func TestBatch3_B58ToB60(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}

	var syncFrame model.FrameSpec
	if err := json.Unmarshal([]byte(`{"sync":[{"bytes":"0xAA"}]}`), &syncFrame); err != nil {
		t.Fatal(err)
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "unrelated-c", RuleID: "cpp-strcpy", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "c", File: "other.c", Line: 12, CWE: "CWE-120",
				},
				{
					ID: "empty-cwe", RuleID: "custom-rule", Type: "VULNERABILITY", Severity: "MEDIUM",
					Language: "python", File: "app.py", Line: 5, CWE: "",
				},
			},
		},
		SBOM: &model.ScanReport{
			Matches: []model.VulnMatch{
				{PackageID: "p-ws", PackageName: "ws", PackageVersion: "8.0.0", VulnID: "CVE-2025-10", Severity: "HIGH", CWE: model.FlexStringSlice{"CWE-9999", "CWE-79"}},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{UID: "IF-SER", Kind: "serial", Name: "UART", File: "uart.c", Spec: &model.InterfaceSpec{Frame: &syncFrame}},
				{UID: "IF-NEWS", Kind: "http-server", Name: "news-api"},
			},
		},
	}

	scenarios, _ := Build(bundle, knowledge)
	for _, sc := range scenarios {
		if sc.File == "other.c" {
			if sc.LinkBasis != "guess" || sc.Reachable {
				t.Errorf("B-58 failed: unrelated C file should be linkBasis=guess reachable=false, got basis=%s reachable=%v", sc.LinkBasis, sc.Reachable)
			}
			if sc.Fuzz == nil || !strings.Contains(strings.Join(sc.Fuzz.Mutators, ","), "preserve-sync(0xAA)") {
				t.Errorf("B-60 failed: expected preserve-sync(0xAA), got %+v", sc.Fuzz)
			}
		}
		if sc.File == "app.py" {
			if sc.CWE != "" || sc.MappedFrom != "CWE-20" {
				t.Errorf("B-60 failed: empty CWE should leave CWE=\"\" and MappedFrom=\"CWE-20\", got CWE=%q MappedFrom=%q", sc.CWE, sc.MappedFrom)
			}
		}
		if sc.SourceID == "CVE-2025-10" {
			if sc.LinkBasis != "none" || sc.Reachable {
				t.Errorf("B-58 failed: ws should not match news-api, got basis=%s reachable=%v", sc.LinkBasis, sc.Reachable)
			}
			if sc.CWE != "CWE-79" || sc.MappedFrom != "" {
				t.Errorf("B-59 failed: expected CWE-79 with empty MappedFrom, got CWE=%s MappedFrom=%s", sc.CWE, sc.MappedFrom)
			}
		}
	}
}

func TestBatch4_B67(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "c-fgets", RuleID: "cpp-strcpy", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "c", File: "other.c", Line: 20, CWE: "CWE-120",
					TaintPath: []model.TaintStep{{Line: 18, Code: "fgets(buf, sizeof(buf), stdin);", Kind: "source"}},
				},
				{
					ID: "var-table", RuleID: "js-sqli-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "javascript", File: "db.js", Line: 10, CWE: "CWE-89",
				},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{UID: "IF-SER", Kind: "serial", Name: "UART", File: "uart.c", Spec: &model.InterfaceSpec{Frame: &model.FrameSpec{Sync: model.FlexTextList{"0xAA"}}}},
				{UID: "IF-DB", Kind: "database", Name: "variable table", File: "db.js"},
			},
		},
	}

	scenarios, _ := Build(bundle, knowledge)
	for _, sc := range scenarios {
		if sc.File == "other.c" {
			if sc.LinkBasis != "guess" {
				t.Errorf("B-67 failed: other.c fgets should be linkBasis=guess, got %s", sc.LinkBasis)
			}
		}
		if sc.File == "db.js" {
			if sc.Environment != nil && sc.Environment.Protocol == "ble" {
				t.Errorf("B-67 failed: 'variable table' must not match protocol 'ble'")
			}
		}
	}
}

func TestBuild_IfaceFlowsDataflow(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}
	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "ssrf-helper", RuleID: "java-ssrf-taint", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "java", File: "java/Fetcher.java", Line: 25, CWE: "CWE-918",
				},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{
					UID: "IF-WEB-001", Kind: "http-server", Name: "Controller", File: "java/UserController.java",
					Flows: []model.IfaceFlow{
						{
							Role: "url", Expr: "target", Loc: "java/Fetcher.java:25", Line: 25,
							Values: []model.IfaceFlowValue{
								{Chain: []model.IfaceFlowHop{{Loc: "java/UserController.java:48"}}},
							},
						},
					},
				},
			},
		},
	}
	scenarios, _ := Build(bundle, knowledge)
	if len(scenarios) != 1 {
		t.Fatalf("expected 1 scenario, got %d", len(scenarios))
	}
	if scenarios[0].LinkBasis != "dataflow" || len(scenarios[0].InterfaceUIDs) == 0 || scenarios[0].InterfaceUIDs[0] != "IF-WEB-001" {
		t.Errorf("expected flows[] to link IF-WEB-001 with linkBasis=dataflow, got uids=%v basis=%s",
			scenarios[0].InterfaceUIDs, scenarios[0].LinkBasis)
	}
}

func TestBuild_CustomRulesAndMultiMethodToolPlaybooks(t *testing.T) {
	dir := t.TempDir()
	ruleJSON := `{
  "format": "auscultix-attack/1",
  "rules": [
    {
      "cwe": "CWE-999",
      "ruleIds": ["custom-org-port-exposure"],
      "name": "Custom Service Port Exposure",
      "category": "penetration",
      "capec": [{"id": "CAPEC-300", "name": "Port Scanning"}],
      "attack": [{"techniqueId": "T1046", "techniqueName": "Network Service Discovery", "tactic": "Discovery"}],
      "probeVectors": ["Open TCP/UDP port enumeration"],
      "expectedOracles": ["Only intended ports reachable"],
      "tools": [
        {
          "tool": "custom-scanner",
          "license": "MIT",
          "purpose": "Custom verification",
          "methods": [
            {"method": "Method A", "command": "custom-scan --fast <TARGET>"},
            {"method": "Method B", "command": "custom-scan --deep <TARGET>"}
          ]
        }
      ]
    }
  ],
  "profiles": [
    {
      "name": "coap",
      "matchKeywords": ["coap"],
      "fuzzSurface": "coap-datagram",
      "mutators": ["option-length-overflow"]
    }
  ]
}`
	rulePath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(rulePath, []byte(ruleJSON), 0644); err != nil {
		t.Fatal(err)
	}

	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}
	if err := knowledge.LoadCustomRules([]string{dir}); err != nil {
		t.Fatalf("LoadCustomRules failed: %v", err)
	}

	bundle := InputBundle{
		SAST: &model.SASTReport{
			Findings: []model.SASTFinding{
				{
					ID: "f1", RuleID: "custom-org-port-exposure", Type: "VULNERABILITY", Severity: "HIGH",
					Language: "go", File: "srv/main.go", Line: 12, CWE: "CWE-20",
				},
			},
		},
		Iface: &model.IfaceReport{
			Interfaces: []model.InterfaceItem{
				{UID: "IF-NET-1", Kind: "http-server", Name: "coap gateway", Protocol: "coap", File: "srv/main.go"},
			},
		},
	}

	scenarios, _ := Build(bundle, knowledge, BuildOptions{IncludeDrafts: true})
	if len(scenarios) != 1 {
		t.Fatalf("expected 1 scenario, got %d", len(scenarios))
	}
	sc := scenarios[0]
	if sc.CAPEC[0].ID != "CAPEC-300" {
		t.Errorf("expected custom ruleId override CAPEC-300, got %+v", sc.CAPEC)
	}
	if sc.Penetration == nil || len(sc.Penetration.Tools) < 3 {
		t.Fatalf("expected multiple open-source tool playbooks, got %+v", sc.Penetration)
	}
	var hasCustom, hasNmapMulti bool
	for _, tp := range sc.Penetration.Tools {
		if tp.Tool == "custom-scanner" && len(tp.Methods) == 2 {
			hasCustom = true
		}
		if tp.Tool == "nmap" && len(tp.Methods) >= 3 {
			hasNmapMulti = true
		}
	}
	if !hasCustom || !hasNmapMulti {
		t.Errorf("expected custom-scanner(2 methods) and nmap(>=3 methods), got %+v", sc.Penetration.Tools)
	}
}

func scenariosFor(t *testing.T, rules string, b InputBundle) []model.AttackScenario {
	t.Helper()
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}
	if rules != "" {
		p := filepath.Join(t.TempDir(), "r.json")
		if err := os.WriteFile(p, []byte(rules), 0644); err != nil {
			t.Fatal(err)
		}
		if err := knowledge.LoadCustomRules([]string{p}); err != nil {
			t.Fatal(err)
		}
	}
	// Draft content (tool playbooks, probe templates) is gated off by default; this helper enables
	// it so tests that exercise tool/probe generation see it. The gated-off path is covered by the
	// IncludeDrafts:false checks in TestBuildScenarios and the B-51 ProbeTemplate test.
	out, _ := Build(b, knowledge, BuildOptions{IncludeDrafts: true})
	return out
}

func sast(f ...model.SASTFinding) *model.SASTReport { return &model.SASTReport{Findings: f} }

func TestLinks(t *testing.T) {
	routes := func(lines ...int) *model.InterfaceSpec {
		var rs []model.HTTPRoute
		for i, l := range lines {
			rs = append(rs, model.HTTPRoute{Method: "GET", Path: "/" + string(rune('a'+i)), Line: l})
		}
		return &model.InterfaceSpec{HTTP: &model.HTTPSpec{Routes: rs}}
	}
	ifaces := &model.IfaceReport{Interfaces: []model.InterfaceItem{
		{UID: "IF-CFG", Kind: "config", Name: "settings", Path: "web/app.py"},
		{UID: "IF-WEB", Kind: "http-server", Name: "app", Path: "web/app.py", Spec: routes(10, 20, 30), TLS: &no},
		{UID: "IF-OTHER", Kind: "http-server", Name: "other", Path: "web/other.py", Spec: routes(5), TLS: &yes},
		{UID: "IF-ROOT", Kind: "http-server", Name: "root", Path: "index.js", Spec: routes(1)},
		{UID: "IF-DB", Kind: "database", Name: "repo", Path: "db/repo.py", TLS: &no},
	}}
	step := func(file string, line int, code string) model.TaintStep {
		return model.TaintStep{File: file, Line: line, Code: code}
	}
	for _, c := range []struct {
		name         string
		f            model.SASTFinding
		basis, uid   string
		entry, proto string
	}{
		{"the route of the function", model.SASTFinding{File: "web/app.py", Line: 25, TaintPath: []model.TaintStep{step("web/app.py", 22, "q = request.args['q']")}}, "same-file", "IF-WEB", "GET /b", "http"},
		{"the file where the data comes in", model.SASTFinding{File: "db/repo.py", Line: 8, TaintPath: []model.TaintStep{step("web/app.py", 31, "q = request.args['q']"), step("db/repo.py", 8, "execute(q)")}}, "dataflow", "IF-WEB", "GET /c", "http"},
		{"another file is a guess", model.SASTFinding{File: "web/views.py", Line: 8, TaintPath: []model.TaintStep{step("web/views.py", 7, "q = request.args['q']")}}, "guess", "IF-WEB", "q = request.args['q']", "http"},
		{"a file of the same name elsewhere", model.SASTFinding{File: "lib/x/index.js", Line: 8}, "none", "", "lib/x/index.js:8", ""},
	} {
		c.f.RuleID, c.f.CWE, c.f.Severity, c.f.Type = "r", "CWE-89", "HIGH", "VULNERABILITY"
		// The second finding shows that both reports have the same root.
		for _, sc := range scenariosFor(t, "", InputBundle{Iface: ifaces, SAST: sast(c.f, model.SASTFinding{RuleID: "z", File: "web/other.py", Line: 1, Type: "VULNERABILITY"})}) {
			if sc.SourceID != "r" {
				continue
			}
			uid := ""
			if len(sc.InterfaceUIDs) > 0 {
				uid = sc.InterfaceUIDs[0]
			}
			if sc.LinkBasis != c.basis || uid != c.uid || sc.Steps[0].Target != c.entry || sc.Environment.Protocol != c.proto {
				t.Errorf("%s: %s %v %q %q", c.name, sc.LinkBasis, sc.InterfaceUIDs, sc.Steps[0].Target, sc.Environment.Protocol)
			}
			if c.basis == "guess" && sc.Environment.TLSEnabled != nil {
				t.Errorf("%s: TLS is taken from a guess", c.name)
			}
		}
	}
}

func TestEnvironments(t *testing.T) {
	for _, c := range []struct{ lang, code, runtime, framework string }{
		{"go", "q := r.URL.RawQuery", "web-backend", ""},
		{"go", "q := plugin.Query()", "web-backend", ""},
		{"go", "q := c.Query(1) // *gin.Context", "web-backend", "gin"},
		{"python", "d = request.get_json()", "web-backend", "flask"},
		{"python", "d = request.GET['q']", "web-backend", "django"},
		{"python", "d = sys.argv[1]", "cli", ""},
		{"typescript", "el.innerHTML = location.hash", "browser-dom", "browser-dom"},
		{"javascript", "a = expression(location.hash)", "browser-dom", "browser-dom"},
		{"java", "String q = getIntent().getStringExtra(\"q\")", "android", "android-sdk"},
		{"c", "gets(b)", "native", ""},
	} {
		sc := scenariosFor(t, "", InputBundle{SAST: sast(model.SASTFinding{RuleID: "r", Language: c.lang, File: "f", Snippet: c.code, Message: "innerHTML, res.send()", CWE: "CWE-89"})})[0]
		if sc.Environment.Runtime != c.runtime || sc.Environment.Framework != c.framework {
			t.Errorf("%s %s: %s %s", c.lang, c.code, sc.Environment.Runtime, sc.Environment.Framework)
		}
	}
}

func TestWhatGetsAScenario(t *testing.T) {
	f := func(typ, cwe string) model.SASTFinding {
		return model.SASTFinding{RuleID: "r", Type: typ, CWE: cwe, File: "a.c", Line: 3, Severity: "HIGH", Language: "c"}
	}
	for _, c := range []struct {
		name, rules string
		f           model.SASTFinding
		want        int
	}{
		{"style", "", f("CODE_SMELL", "CWE-561"), 0},
		{"bug with an effect on security", "", f("BUG", "CWE-415"), 1},
		{"other bug", "", f("BUG", "CWE-390"), 0},
		{"unknown weakness", "", f("VULNERABILITY", "CWE-1104"), 1},
		{"removed by a user", `{"format":"auscultix-attack/1","remove":{"rules":["CWE-89"]}}`, f("VULNERABILITY", "CWE-89"), 0},
		{"removed by rule", `{"remove":{"rules":["R"]}}`, f("VULNERABILITY", "CWE-89"), 0},
	} {
		if got := len(scenariosFor(t, c.rules, InputBundle{SAST: sast(c.f)})); got != c.want {
			t.Errorf("%s: %d scenarios", c.name, got)
		}
	}
	two := scenariosFor(t, "", InputBundle{SAST: sast(f("VULNERABILITY", "CWE-89"), f("VULNERABILITY", "CWE-89"))})
	if two[0].ID == two[1].ID {
		t.Errorf("two findings on one line have the same id %s", two[0].ID)
	}
}

func TestComponents(t *testing.T) {
	m := func(id, reach string) model.VulnMatch {
		return model.VulnMatch{PackageID: id, PackageName: id, VulnID: "CVE-" + id, Severity: "HIGH", PackageType: "npm", CWE: model.FlexStringSlice{"CWE-79"}, Reachability: reach}
	}
	rep := &model.ScanReport{Matches: []model.VulnMatch{m("a", ""), m("b", ""), m("c", "reachable")}}
	rep.SBOM.Packages = []model.Package{{ID: "a", Scope: "runtime"}, {ID: "b", Scope: "dev"}}
	by := map[string]model.AttackScenario{}
	for _, sc := range scenariosFor(t, "", InputBundle{SBOM: rep}) {
		by[sc.SourceID] = sc
	}
	if a, b := by["CVE-a"], by["CVE-b"]; b.Score >= a.Score || a.Reachable {
		t.Errorf("runtime %v %v, dev %v", a.Score, a.Reachable, b.Score)
	}
	if !by["CVE-c"].Reachable {
		t.Error("a component whose vulnerable function is called is not reachable")
	}
	if n := len(by["CVE-a"].Penetration.Tools); n > 0 {
		t.Errorf("%d tools for a component without an address", n)
	}
}

func TestToolsAreData(t *testing.T) {
	web := sast(model.SASTFinding{RuleID: "r", CWE: "CWE-89", File: "a.py", Language: "python", Snippet: "request.args"})
	tools := func(rules string) string {
		var names []string
		for _, tp := range scenariosFor(t, rules, InputBundle{SAST: web})[0].Penetration.Tools {
			names = append(names, tp.Tool)
		}
		return strings.Join(names, " ")
	}
	if got := tools(""); !strings.Contains(got, "nmap") || !strings.Contains(got, "curl") || strings.Contains(got, "adb") {
		t.Errorf("built in: %s", got)
	}
	got := tools(`{"tools":[{"tool":"check","purpose":"p","methods":[{"method":"m","command":"check <URL>"}],"when":{"runtimes":["web-backend"]}}],"remove":{"tools":["masscan"]}}`)
	if !strings.Contains(got, "check") || strings.Contains(got, "masscan") {
		t.Errorf("changed by a user: %s", got)
	}
}

func TestMermaidCutsWholeLetters(t *testing.T) {
	if s := escMermaid(strings.Repeat("가", 80)); !strings.HasSuffix(s, "가...") {
		t.Error(s)
	}
}

// TestSCAShortPackageNameDoesNotLinkByName: a 1-2 char package name must not link an interface by a
// coincidental word-token match in its name; a >=3 char name still links.
func TestSCAShortPackageNameDoesNotLinkByName(t *testing.T) {
	ifaces := &model.IfaceReport{Interfaces: []model.InterfaceItem{
		{UID: "IF-GO", Kind: "http-server", Name: "go-service"},
		{UID: "IF-JWT", Kind: "http-server", Name: "jwt-auth"},
	}}
	mk := func(name string) *model.ScanReport {
		return &model.ScanReport{Matches: []model.VulnMatch{
			{PackageID: "p-" + name, PackageName: name, PackageVersion: "1.0.0", VulnID: "CVE-" + name,
				Severity: "HIGH", PackageType: "npm", CWE: model.FlexStringSlice{"CWE-79"}},
		}}
	}
	for _, sc := range scenariosFor(t, "", InputBundle{SBOM: mk("go"), Iface: ifaces}) {
		if sc.SourceID == "CVE-go" && (sc.LinkBasis == "name" || len(sc.InterfaceUIDs) > 0) {
			t.Errorf("short name 'go' linked by name: basis=%s uids=%v", sc.LinkBasis, sc.InterfaceUIDs)
		}
	}
	linked := false
	for _, sc := range scenariosFor(t, "", InputBundle{SBOM: mk("jwt"), Iface: ifaces}) {
		if sc.SourceID == "CVE-jwt" && sc.LinkBasis == "name" {
			linked = true
		}
	}
	if !linked {
		t.Error("3-char name 'jwt' should still link to jwt-auth by name")
	}
}

// TestNoCAPECDoesNotMislabelStep: with no CAPEC, the deliver_probe step must not put the CWE id in
// the capecId slot; capecId is empty and the CWE is carried in its own field.
func TestNoCAPECDoesNotMislabelStep(t *testing.T) {
	rules := `[{"cwe":"CWE-9999","name":"NoCapec","category":"penetration","attack":[{"techniqueId":"T1","techniqueName":"n","tactic":"Execution"}],"probeVectors":["p"],"expectedOracles":["o"]}]`
	web := sast(model.SASTFinding{RuleID: "r", CWE: "CWE-9999", File: "a.c", Language: "c", Snippet: "strcpy", Type: "VULNERABILITY"})
	scs := scenariosFor(t, rules, InputBundle{SAST: web})
	if len(scs) == 0 {
		t.Fatal("no scenario")
	}
	seen := false
	for _, st := range scs[0].Steps {
		if st.StepKey == "deliver_probe" {
			seen = true
			if v := st.Data["capecId"]; v != "" {
				t.Errorf("capecId must be empty with no CAPEC, got %v", v)
			}
			if v := st.Data["cwe"]; v != "CWE-9999" {
				t.Errorf("cwe should be CWE-9999, got %v", v)
			}
		}
	}
	if !seen {
		t.Fatal("no deliver_probe step")
	}
}

// TestSCARuntimeFromData: the package-type to runtime mapping comes from the environments data
// (ecosystems field), not a hardcoded switch. An unmapped type falls back to "library".
func TestSCARuntimeFromData(t *testing.T) {
	knowledge, err := kb.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"npm":     "web-backend",
		"maven":   "web-backend",
		"pypi":    "web-backend",
		"binary":  "native",
		"cpp":     "native",
		"cargo":   "library", // not mapped: default
		"UNKNOWN": "library",
	}
	for pt, want := range cases {
		env := inferSCAEnvironment(knowledge, model.VulnMatch{PackageType: pt}, nil)
		if env.Runtime != want {
			t.Errorf("%s: runtime = %q, want %q", pt, env.Runtime, want)
		}
	}
}
