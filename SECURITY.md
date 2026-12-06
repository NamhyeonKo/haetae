# Security policy

Haetae parses attacker input (the decoy shell in `src/trap/`) and serves a local HTTP API (`src/http.c`),
so we take memory-safety and escape bugs seriously.

## Supported versions

Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository.

Include the affected binary (`haetae`, `haetae-trap`, `haetaed`, `llm_helper`), steps to reproduce,
and `--trace` output if relevant. You should get a reply within 7 days.

In scope, for example:

- a way for an attacker in the decoy shell to run real commands, read files outside the session tree,
  or reach the network;
- memory-safety bugs reachable from decoy-shell input, the HTTP API or LLM output;
- a way for the LLM to call anything outside the allow-list in `src/harness.c`;
- API keys or other secrets leaking into logs, reports or images.

Not a vulnerability: the fake credentials under `decoy/template/` (they are bait, see
[decoy/README.md](decoy/README.md)), and the deliberately weak `backup` account in the lab image.
