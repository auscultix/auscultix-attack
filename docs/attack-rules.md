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

## 3. 내장 오픈소스 도구 플레이북 (`penetration.tools[]`)

시나리오의 실행 환경(`runtime`, `protocol`, `cwe`)과 연결된 인터페이스에 따라 아래 오픈소스 도구와 **다중 실행 방법(`methods[]`)** 이 자동으로 포함됩니다.

- **포트·네트워크 서비스 스캔**: `nmap` (TCP SYN+버전, 전체 포트 `-p-`, UDP 상위 포트, NSE 안전/취약점 스크립트), `rustscan`, `masscan`
- **웹/API 점검**: `curl` (헤더/상태, OPTIONS, JSON 경계 입력, 인증 제거 비교), `httpx`, `ffuf`, `nuclei`
- **TLS/암호화 점검**: `testssl.sh`, `openssl`
- **프로토콜 특화**: `mosquitto_sub`/`mosquitto_pub` (MQTT), `mbpoll` (Modbus), `grpcurl` (gRPC), `websocat` (WebSocket)
- **Android / Native**: `adb`, `jadx`, `afl-fuzz`, `radamsa`
