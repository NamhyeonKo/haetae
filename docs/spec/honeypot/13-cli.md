# 13. haetae CLI extension

## Added tools (read-only, on the harness allow-list)
| Tool | Args | Output |
|---|---|---|
| `trap_sessions` | `[hours]` (default 24) | One line per session: IP, dwell time, command count, bait accesses, AI signal count |
| `trap_replay` | `<session>` | Command timeline (at most 4 KB, head and tail summarised) |
| `trap_stats` | none | Shared-memory stats (consistent read under `sem_wait`) |
| `trap_iocs` | `<session>` | IPs, download URLs, typed passwords, canary values |

## Example
```
haetae> analyse today's attackers
 ▸ CALL trap_sessions 24
 ▸ CALL trap_replay 20261203-104500-4321
 ▸ CALL trap_iocs 20261203-104500-4321
 ANSWER
 RISK: HIGH
 SUMMARY: 203.0.113.7 got in with a weak password, hunted credentials, took the fake .env, tried to install a miner
 FINDINGS: - stages: reconnaissance → credential access → persistence (cron) → download
           - likely an AI agent: reacted to the canary notice, steady 0.8–1.1 s command gaps
 FIX: consider blocking 203.0.113.7
```
- The system prompt asks for attack stages in MITRE ATT&CK tactic names.

## Proposed response

`FIX` holds responses for the operator to review. The CLI and the dashboard show the same content.

## Done criteria
- [ ] Sessions stored by the daemon can be queried with the 4 tools
- [ ] One question yields attack stages, AI verdict, IOCs and FIX
- [ ] The proposed response is kept in the CLI output and the report
