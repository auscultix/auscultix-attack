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

## Flags: pack and user rules

- `-pack <folder>`: the signed attack pack. `manifest.json` (`schema` 1) lists every file with its SHA-256; a file outside the folder, a missing file or a hash mismatch stops the run (exit 1). The Auscultix app passes its `attack` pack here.
- `-rules <file|folder>`: user rules and profiles (JSON, repeatable). They are read after the pack and change, add to or remove from it.

These meanings are the same in every Auscultix engine: `-pack` is a signed pack, `-rules` is the user's rules.

## Contract

- `version` (or `-version`) prints `auscultix-attack <version> (contract 1)`.
- Exit codes: `0` ok, `1` failure (unreadable or invalid input, pack or rules; output not written; a failed `-quality-gate`), `2` usage error (bad flag, no input, unknown `-o` format).
- Standard error carries only `PROGRESS <0-100> <message>` lines and `error: …` messages.
- `-o fmt=file` writes the file atomically (temporary file in the same folder, then rename), so a reader never sees half a file.
- The JSON report starts with `tool`/`toolVersion` and the same values as `engine`/`version`, the header names the other engines use.
