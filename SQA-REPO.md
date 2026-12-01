# SQA Project Report: JUNIEL

**Team:** JUNIEL (Justin Diehl, Daniel Choi)
**Repository:** https://github.com/Rolliepollies/JUNIEL-FALL2026-SQA
**Project under test:** SLI-KUBE, a tool that scans Kubernetes manifests for security misconfigurations ([`slikube/`](slikube/))

## 1. Have we completed all tasks?

Yes, all tasks are complete.

| # | Task | Status |
|---|---|---|
| 1 | Unpack `slikube.zip` | ✅ Done. The project is in [`slikube/`](slikube/) |
| 2 | Add team to the spreadsheet | ✅ Done |
| 3 | GitHub repo named `TEAMNAME-FALL2026-SQA` | ✅ Done. The repo is `JUNIEL-FALL2026-SQA` (public) |
| 4 | `README.md` with team name and members | ✅ Done. See [`README.md`](README.md) |
| 4.a | `fuzz.py` fuzzes 10 methods, reports bugs, runs in GitHub Actions | ✅ Done. Found 10 bugs (see section 2) |
| 4.b | Forensics added to 10 methods | ✅ Done |
| 4.c | Continuous integration with GitHub Actions | ✅ Done. All runs on `main` pass |
| 5 | Report (`SQA-REPO.md`) | ✅ This file |

## 2. How to identify our implementation

### 4.a Fuzzing: [`fuzz.py`](fuzz.py)

- **Phase 1** (`property_fuzz`) checks 10 methods in `slikube/parser.py` against 200 valid generated Kubernetes ConfigMaps: `readYAMLAsStr`, `checkParseError`, `loadMultiYAML`, `getSingleDict4MultiDocs`, `checkIfValidK8SYaml`, `checkIfWeirdYAML`, `getKeyRecursively`, `getValuesRecursively`, `getValsFromKey` and `keyMiner`.
- **Phase 2** (`robustness_fuzz`) feeds 300 rounds of malformed inputs to the same methods, plus `scanner.runScanner` and `graphtaint.constructHelmString`. The inputs include `None`, numbers, wrong container types, deeply nested dictionaries, broken YAML files and empty folders.
- **Results** are written to `fuzz_report.json`. The copy from CI is [`logs/fuzz_report.json`](logs/fuzz_report.json).

**Bugs discovered by `fuzz.py`:**

| # | Method | Exception | Location | Trigger |
|---|---|---|---|---|
| 1 | `runScanner` | `UnboundLocalError` | `scanner.py:739` | A folder with no YAML files |
| 2 | `constructHelmString` | `ValueError` | `graphtaint.py:23` | Value with 2 items instead of 3 |
| 3 | `constructHelmString` | `TypeError` | `graphtaint.py:23` | Integer instead of a tuple |
| 4 | `constructHelmString` | `TypeError` | `graphtaint.py:25` | Non-string keys |
| 5 | `checkIfWeirdYAML` | `TypeError` | `parser.py:119` | Non-string path |
| 6 | `getSingleDict4MultiDocs` | `TypeError` | `parser.py:468` | Non-list input |
| 7 | `keyMiner` | `RecursionError` | `parser.py:135` | Dictionary nested 2,000 levels deep |
| 8 | `getKeyRecursively` | `RecursionError` | `parser.py:158` | Dictionary nested 2,000 levels deep |
| 9 | `getValuesRecursively` | `RecursionError` | `parser.py:176` | Dictionary nested 2,000 levels deep |
| 10 | `getValsFromKey` | `RecursionError` | `parser.py:219` | Dictionary nested 2,000 levels deep |

### 4.b Forensics: [`slikube/parser.py`](slikube/parser.py)

- **The logger** is the `_audit_parser` decorator (line 46), which writes records through `_write_parser_audit` (line 36).
- **It is applied (`@_audit_parser`) to 10 methods:**
  - `checkIfWeirdYAML` (line 114)
  - `keyMiner` (125)
  - `getKeyRecursively` (148)
  - `getValuesRecursively` (170)
  - `checkIfValidK8SYaml` (187)
  - `getValsFromKey` (207)
  - `readYAMLAsStr` (231)
  - `checkParseError` (239)
  - `loadMultiYAML` (258)
  - `getSingleDict4MultiDocs` (464)
- **What a record contains:** when the `SLIKUBE_AUDIT` environment variable is set to a file path, each call writes one JSON line with:
  - the function, input type and file path;
  - whether it returned or raised an error, and the exception type;
  - the result type or size;
  - a timestamp, duration, run ID and process ID.

  File contents are never logged, so secrets the scanner finds don't leak into the log.
- **Evidence:** [`logs/slikube-audit-sample.jsonl`](logs/slikube-audit-sample.jsonl) is a sample from CI. [`logs/audit-summary.json`](logs/audit-summary.json) summarizes the full log: 22,103 records, 8,085 of them errors.

### 4.c Continuous integration: [`.github/workflows/ci.yml`](.github/workflows/ci.yml)

The workflow runs on every push and pull request to `main`:
1. Install dependencies.
2. Lint with flake8.
3. Run the parsing tests.
4. Run the legacy tests (for information only, because they use file paths from the original author's computer).
5. Run `fuzz.py` with forensics on.
6. Upload the fuzz report and audit log as the `fuzz-and-forensics` artifact.

Run history: [Actions tab](https://github.com/Rolliepollies/JUNIEL-FALL2026-SQA/actions).

### Screenshots

![GitHub Actions runs](screenshots/ci-runs.png)
![Fuzzer output in CI](screenshots/fuzz-step.png)
![Forensics audit log entries](screenshots/audit-log.png)

## 3. How to replicate our work

**Locally** (Python 3.11):

```bash
git clone https://github.com/Rolliepollies/JUNIEL-FALL2026-SQA.git
cd JUNIEL-FALL2026-SQA
pip install -r slikube/requirements.txt
```

1. **Fuzzing:** `python fuzz.py`. It prints the 10 bugs and writes `fuzz_report.json`. The seed is fixed (5710), so you get the same results every time.
2. **Forensics:** set `SLIKUBE_AUDIT` to a file path and run the fuzzer, which calls the 10 instrumented methods:
   ```powershell
   # PowerShell
   $env:SLIKUBE_AUDIT = Join-Path (Get-Location).Path 'slikube-audit.jsonl'
   python fuzz.py
   ```
   ```bash
   # Bash
   SLIKUBE_AUDIT="$PWD/slikube-audit.jsonl" python fuzz.py
   ```
   The audit records are in `slikube-audit.jsonl`.
3. **Tests:** `cd slikube` and then `python TEST_PARSING.py`.

**In GitHub Actions:** push a commit or open a pull request to `main`, or start the "SQA CI" workflow by hand from the Actions tab. When the run finishes, download the `fuzz-and-forensics` artifact from the bottom of the run's summary page.

## 4. What we learned

Fuzzing found 10 crashes in seconds that the project's existing hand-written tests never caught, because those tests only used realistic inputs. Setting up continuous integration showed that much of the original project only worked on its author's machine: many tests used absolute file paths, `requirements.txt` was saved in the wrong encoding, and `main.py` was missing imports. Adding forensics taught us that logging has to be designed carefully, because it should never record sensitive data, and wrapping every call even made recursive methods hit Python's recursion limit sooner.
