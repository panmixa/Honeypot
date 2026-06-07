# tester/

Educational module for generating test traffic against the honeypot.

> **WARNING:** use ONLY on authorized targets — your local rig or lab.

## Usage

```bash
npm run tester            # show help
npm run tester:crawl      # walk common decoy paths
npm run tester:forms      # POST to login/search/upload
npm run tester:scenario   # bundled scenario: crawl → admin → login → api → upload
```

## CLI flags

| flag | meaning | default |
|---|---|---|
| `--base <url>`   | honeypot base URL                | `http://127.0.0.1:8080` |
| `--seed <s>`     | seed for reproducibility         | random |
| `--depth <n>`    | how many expansion iterations    | `1` |
| `--count <n>`    | how many POST requests           | `20` |
| `--host <h>`     | host for `scan` (nmap)           | `127.0.0.1` |
| `--ports <r>`    | port range for `scan`            | `1-1024` |

## Commands

- `crawl`       — sequential GETs over common scanner paths
- `forms`       — POST requests to login / search / upload
- `scenario basic` — bundled multi-step scenario
- `scan`        — launches `nmap` if installed
