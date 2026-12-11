# auscultix-attack 사용자 규칙 및 오픈소스 도구 플레이북 확장 가이드 (`auscultix-attack/1`)

## 1. 확장 방법 (`-rules` / `-pack`)

`auscultix-attack`은 재컴파일 없이 외부 JSON 파일 또는 폴더를 `-rules` 옵션(여러 번 지정 가능)으로 불러와 **시나리오 지식 규칙(`rules`)**, **오픈소스 도구 플레이북(`tools`)**, **프로토콜 프로파일(`profiles`)** 을 자유롭게 추가·재정의할 수 있습니다.

```powershell
auscultix-attack -sast sast.json -iface iface.json -rules custom-rules/ -o json=attack.json
```

## 2. 규칙 파일 형식 (`format: "auscultix-attack/1"`)

```json
{
  "format": "auscultix-attack/1",
  "rules": [
    {
      "cwe": "CWE-918",
      "ruleIds": ["custom-org-ssrf", "java-ssrf-taint"],
      "name": "Internal SSRF Verification",
      "category": "penetration",
      "capec": [
        { "id": "CAPEC-664", "name": "Server Side Request Forgery" }
      ],
      "attack": [
        { "techniqueId": "T1190", "techniqueName": "Exploit Public-Facing Application", "tactic": "Initial Access" }
      ],
      "probeVectors": [
        "내부 루프백·메타데이터 주소 차단 여부 확인",
        "허용 도메인 화이트리스트 우회 여부 확인"
      ],
      "expectedOracles": [
        "비허용 내부 주소 요청 시 4xx/차단 응답 반환"
      ],
      "tools": [
        {
          "tool": "nmap",
          "license": "GPL-2.0",
          "purpose": "포트 및 서비스 노출 확인",
          "methods": [
            { "method": "TCP SYN + 서비스/버전 탐지", "command": "nmap -sS -sV -Pn -p <PORTS> <TARGET>" },
            { "method": "전체 포트 + 기본 안전 스크립트", "command": "nmap -p- -sV -sC <TARGET>" },
            { "method": "UDP 주요 포트 스캔", "command": "nmap -sU --top-ports 100 <TARGET>" }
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
      "mutators": ["option-length-overflow", "token-length-mismatch"],
      "tools": [
        {
          "tool": "nmap",
          "license": "GPL-2.0",
          "purpose": "CoAP(UDP 5683) 서비스 및 리소스 탐색",
          "methods": [
            { "method": "UDP CoAP 포트 확인", "command": "nmap -sU -sV -p 5683 <TARGET>" },
            { "method": "NSE CoAP 리소스 조회", "command": "nmap -sU -p 5683 --script coap-resources <TARGET>" }
          ]
        }
      ]
    }
  ]
}
```

## 3. 내장 지식도 같은 형식입니다

엔진 안의 지식은 코드가 아니라 [`pkg/kb/data/`](../pkg/kb/data) 의 파일이며, 위와 같은 형식입니다. 읽는 순서는 **내장 → `-pack` → `-rules`** 이고, 나중에 읽은 것이 먼저 읽은 것을 고칩니다.

| 파일 | 내용 |
|---|---|
| `knowledge.json` | CWE → CAPEC → ATT&CK, 확인 방법, 판정 기준 (`rules`) |
| `protocols.json` | 프로토콜별 시험 범위 (`profiles`) |
| `environments.json` | 코드에서 실행 환경과 프레임워크를 알아보는 낱말 (`environments`) |
| `tools.json` | 조건이 맞으면 덧붙이는 오픈소스 도구 (`tools`) |

### 고치기

같은 `cwe` (또는 프로파일 `name`)를 적으면 **적은 항목만** 바뀌고 나머지는 그대로입니다. `tools` 와 `environments` 는 같은 이름의 항목을 통째로 바꿉니다.

### 빼기

```json
{
  "format": "auscultix-attack/1",
  "remove": { "rules": ["CWE-489", "my-rule-id"], "tools": ["masscan"], "profiles": ["ble"], "environments": ["cli"] }
}
```

`rules` 에 적은 CWE 나 룰의 결과에는 시나리오를 만들지 않습니다.

### `rules` 의 나머지 키

| 키 | 뜻 |
|---|---|
| `ruleIds` | 이 룰의 결과는 CWE 와 관계없이 이 항목을 씀 |
| `aliases` | 따로 지식이 없는 가까운 CWE. 이 항목을 대신 쓰고 결과의 `mappedFrom` 으로 알림. 그 CWE 의 항목을 따로 만들면 그것이 먼저 |
| `ruleWords` | CWE 를 모를 때 룰 ID 에 든 낱말로 고름 |
| `category` | `penetration` · `fuzz` · `combined` (없으면 `penetration`) |

고르는 순서: `ruleIds` → 아는 CWE → `aliases` → `ruleWords` → CWE-20.

### `environments`

위에서부터 처음 맞는 것을 씁니다. 사용자가 더한 것은 내장보다 먼저 봅니다.

```json
{ "name": "fastify", "languages": ["javascript", "typescript"], "contains": ["fastify"], "runtime": "web-backend", "framework": "fastify" }
```

`contains` 는 대소문자를 가리지 않고, 낱말의 첫머리부터 맞아야 합니다 (`gin.` 은 `plugin.` 에 맞지 않음).

### `tools` 의 조건 (`when`)

하나라도 맞으면 붙습니다.

| 키 | 뜻 |
|---|---|
| `runtimes` · `protocols` · `cwes` | 실행 환경 · 프로토콜 · CWE |
| `network: true` | 네트워크 인터페이스와 이어짐 |
| `cleartext: true` | 이어진 인터페이스에 TLS 가 없음 |

`rules` 와 `profiles` 안의 `tools` 는 그 약점이나 프로토콜에 늘 붙습니다.

### 잘못 적은 파일

`-rules` 파일에 모르는 키가 있거나 꼭 있어야 할 값이 없으면 종료 코드 2 로 끝나고 이유를 알립니다.

## 4. 인터페이스와 잇는 근거 (`linkBasis`)

| 값 | 뜻 | `reachable` |
|---|---|---|
| `dataflow` | 값이 들어온 파일(`taintPath` 의 첫 단계)이나 인터페이스의 값이 지나는 줄(`flows`)이 맞음 | 예 |
| `same-file` | 약점과 인터페이스가 같은 파일 | 예 |
| `name` | 구성요소 이름이 인터페이스 이름에 있음 | 예 |
| `guess` | 종류만 맞음. 진입점 · TLS · 인증은 이 인터페이스에서 가져오지 않음 | `taintPath` 가 있을 때만 |
| `none` | 이을 것이 없음 | `taintPath` 가 있거나, SBOM 의 `reachability` 가 `reachable` 일 때만 |

한 파일에 주소가 여럿이면 값이 들어온 줄 바로 앞의 주소를 진입점으로 씁니다. 인증 정보가 결과에 없으면 "인증 없음" 으로 보지 않고 비워 둡니다.

## 5. 내장 오픈소스 도구 플레이북 (`penetration.tools[]`)

시나리오의 실행 환경(`runtime`, `protocol`, `cwe`)과 연결된 인터페이스에 따라 아래 오픈소스 도구와 **다중 실행 방법(`methods[]`)** 이 자동으로 포함됩니다.

- **포트·네트워크 서비스 스캔**: `nmap` (TCP SYN+버전, 전체 포트 `-p-`, UDP 상위 포트, NSE 안전/취약점 스크립트), `rustscan`, `masscan`
- **웹/API 점검**: `curl` (헤더/상태, OPTIONS, JSON 경계 입력, 인증 제거 비교), `httpx`, `ffuf`, `nuclei`
- **TLS/암호화 점검**: `testssl.sh`, `openssl`
- **프로토콜 특화**: `mosquitto_sub`/`mosquitto_pub` (MQTT), `mbpoll` (Modbus), `grpcurl` (gRPC), `websocat` (WebSocket)
- **Android / Native**: `adb`, `jadx`, `afl-fuzz`, `radamsa`
