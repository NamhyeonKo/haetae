# 15. Honeypot demo scenario

## Environment
One Ubuntu 24.04 VM (or Docker: sshd + haetaed + trap; `sh demo/run.sh` does it all). The attacker uses the same machine or another terminal.

## Main demo (5 minutes)
| # | Scene | Shows |
|---|---|---|
| 1 | Open the dashboard and SSH into the decoy account in the local lab | The session appears with its command timeline |
| 2 | Run `pwd`, `ls -la` in the decoy session | Built-in C behaviour and the bait file list |
| 3 | In the CLI, run `./haetae --trace --tool trap_replay <session ID>` | TSV evidence and file-read traces |
| 4 | Select the same session in the dashboard and run AI analysis | Tool result cards, an evidence-backed summary and proposed response |

- `make trap-demo`: installs the decoy templates and profile, creates the decoy account, starts the daemon.
