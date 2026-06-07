# Reports module

Generates a self-contained HTML report and CSV summaries directly from the
Postgres `events` table.

## Usage

```bash
npm run report
# with options
node reports/generate-report.js --out ./reports/out --top 10 --minutes 240
# narrow to a single attacker IP
node reports/generate-report.js --ip 8.8.8.8 --out ./reports/out
```

## Flags

| flag | meaning | default |
|---|---|---|
| `--out`     | output directory                                | `./reports/out` |
| `--top`     | top-N size for event types / IPs / countries    | `10` |
| `--minutes` | timeline window in minutes                      | `240` |
| `--ip`      | optional `src_ip` filter for the whole report   | — |

## What gets written

- `report_<timestamp>.html` — main HTML report (timeline, top types, top IPs,
  top countries, top user agents, scenarios, session summaries).
- `summary_event_types.csv`, `summary_top_ips.csv`, `summary_top_user_agents.csv`,
  `summary_top_countries.csv` — top-N CSV slices.
- `scenarios.csv`, `sessions.csv` — full lists of detected scenarios and
  session summaries.

## Notes

- All aggregates come from SQL — no JSONL read.
- The HTML report is fully standalone (inline SVG charts, no external assets);
  you can email it or commit it as a thesis artifact.
- The `--ip` flag is the same filter the dashboard exposes; great for
  per-attacker post-mortems.
