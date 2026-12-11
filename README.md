# auscultix-attack

Offline Penetration & Fuzz Test Scenario Generation Engine for Auscultix.

- Correlates `auscultix-sast` findings, `auscultix-sbom` vulnerability matches, and `auscultix-iface` attack surfaces (`IF-*`).
- Maps vulnerabilities via **CWE → CAPEC → MITRE ATT&CK** into structured kill-chain steps, verification oracles, fuzzing mutator/seed strategies, and Mermaid attack-flow diagrams.
- All knowledge is data (`pkg/kb/data/*.json`); packs (`-pack`) and user files (`-rules`) change, add to or remove from it: see [docs/attack-rules.md](docs/attack-rules.md).
- Runs 100% offline with atomic file output, `PROGRESS` reporting, and `auscultix-attack.engine.json` contract manifest.

## Usage

```bash
auscultix-attack version
auscultix-attack -sast sast.json -sbom match.json -iface iface.json -o json=scenarios.json
auscultix-attack -sast sast.json -iface iface.json -o markdown=scenarios.md
```
