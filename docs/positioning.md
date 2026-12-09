# Positioning: what Haetae does differently

> Korean: [readme/positioning.ko.md](readme/positioning.ko.md)

## One sentence

**The LLM never faces the attacker. The attacker's AI pays; the defender's AI works behind the line, read-only.**

## Related work (December 2026)

| Project | What faces the attacker | Detects AI attackers | Makes the attacker pay | Defender-side analysis | Form |
|---|---|---|---|---|---|
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | LLM generates every SSH/HTTP reply | — | — | — | Go framework, own SSH server |
| [shelLM](https://github.com/stratosphereips/shelLM) ([paper](https://arxiv.org/abs/2309.00155)) | LLM generates shell output | — | — | — | Research prototype |
| [LLMHoney](https://arxiv.org/abs/2509.01463) | Dictionary VFS + LLM fallback | — | — | — | AsyncSSH server |
| [LLM Honeypot](https://arxiv.org/abs/2409.08234), [HoneyGPT](https://www.cse.psu.edu/~sxz16/papers/HoneyGPT.pdf) | Fine-tuned / prompted LLM | — | — | — | Research |
| [DECEIVE](https://www.splunk.com/en_us/blog/security/deceive-ai-honeypot-concept.html) (Splunk) | LLM simulates the whole system | — | — | Session summary | Proof of concept |
| [LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) (Palisade) | Cowrie (static) | Prompt injection + timing | — | — | Internet-wide measurement |
| [AgentTrap](https://arxiv.org/abs/2610.02869), [Gingerbread House](https://arxiv.org/abs/2611.07611), [aitarpit](https://github.com/rbidou/aitarpit) | Stateful decoys | Yes | Delays, diversion, honeytokens | — | Research / web-focused |
| KISA directory: Coontec TeraGRID, Amgine Cyberflare | Enterprise decoy network | Not AI-specific | — | XDR / CTI | Commercial appliances |
| **Haetae** | **Deterministic C shell behind the real OpenSSH** | **3 signals + canary notice** | **Tarpit after the AI verdict** | **LLM investigator with allow-listed read-only tools, proposes FIX** | **One Linux host, OS primitives only** |

## Four differences

### 1. The LLM never faces the attacker
Most LLM honeypots put a model in the reply path. That has three costs:
- **Prompt injection runs both ways.** The attacker can talk to the honeypot's model.
- **Inconsistency.** The model invents files and credentials that contradict earlier answers.
- **Per-command API cost and latency** grow with the attacker's activity.

We measured this ourselves ([honeypot-bench.md](honeypot-bench.md)). With the LLM in the SSH reply path, it invented credentials different from the real bait and sometimes refused out of character, so only 5 of 10 runs were fooled. After moving the syntax agents actually use into C, 10 of 10 runs were fooled and none raised suspicion. SSH sessions now never start the LLM (`S.no_llm = 1` in `src/trap/trap.c`, checked by `demo/trap_test.sh`).

### 2. Cost asymmetry: the tarpit
An AI attack agent is cheap to run but pays for wall-clock time and tokens. Once a session reaches the AI verdict (`ai >= 2`), every answer is delayed. The delay comes from `profile.conf` `tarpit_ms`, jittered between 50% and 150% of that value, because a fixed delay would itself be a fingerprint. On our side it costs one sleeping process (`clock_nanosleep` on an absolute `CLOCK_MONOTONIC` deadline, so signals never stretch it). People are not slowed down before the verdict. The dashboard and `trap_sessions` show how long each agent was held.

### 3. A closed loop on one host: deceive → attribute → respond
- Every session gets its own canary. The bait files carry it, so a credential that later shows up elsewhere points back to the exact session.
- When the bait usernames appear in a real `sshd` login attempt (`auth.log`), the daemon raises an alert.
- The operator asks in natural language. The LLM can call only allow-listed read-only tools, and it answers with RISK, FINDINGS and FIX proposals for a human to apply.

Palisade's honeypot measures AI attackers but stops at detection. The KISA products separate deception (TeraGRID, Cyberflare) from AI analysis (Igloo AiR).

### 4. Built from OS primitives, not a fake protocol stack
The real OpenSSH handles the protocol, and `ForceCommand` starts the decoy shell. So there is no Cowrie, AsyncSSH or Go SSH server to fingerprint, and no extra network service. Everything else uses the operating system directly: message queues, POSIX shared memory and semaphores, `fcntl` record locks, `setrlimit`, signals, `fork`/`exec` and pipes ([syscall map](spec/10-syscall-map.md)).

## Limits (stated openly)
- **Who actually logs in.** Exposed to the internet, the decoy mostly catches password-guessing bots; AI agents are still rare in the wild (Palisade logged 800,000+ attempts and only a handful of AI candidates). The realistic use is an **internal tripwire**: breadcrumbs on real servers point at the decoy, and an agent moving laterally follows them. In our lab 8 of 10 runs did so on their own ([bench](honeypot-bench.md)), but that is a lab with one obvious breadcrumb, not a production network.
- **The `./demo.sh` attackers are scripted.** They replay fixed commands with agent-like 3-4 s gaps; the measured LLM-agent runs are in the bench.
- **The AI notice cuts both ways.** Demanding wordings (in the banner or `/etc/agent-policy`) made agents stop before the bait: still detected by the key login, but nothing read. The shipped wording keeps them going (4 of 4 read the bait), but then they skip the policy file, so with real agents the AI verdict rarely reached 2 and the **tarpit rarely ran**. In the lateral-movement case detection rests on the key login, not on the AI verdict.
- **The decoy host itself.** A local user on the decoy can spot it (`/usr/local/bin/haetae-trap`, the `Match User backup` block in `sshd_config`); install now hides the templates from other users. Deploy the decoy as its own host.
- **Deception-aware agents.** [Rouxii](https://arxiv.org/abs/2609.26555) reports that agents told about honeypot fingerprints evade decoys. Any deception, ours included, is an arms race.
- **Short sessions.** Two-command sessions often stay below the AI threshold, because there are too few gap samples (see the bench, round 3).
- **Misclassified people.** A person misjudged as an AI is slowed down. The threshold needs 2 of 3 independent signals for this reason.

## Extension paths (designed, not built)
| Idea | Mechanism | Why not now |
|---|---|---|
| Per-session kernel isolation | `unshare(CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID)` + seccomp, on top of the path sandbox | Needs a privileged helper and careful review |
| Honeyfiles on production servers | `inotify` (`IN_OPEN`/`IN_ACCESS`) or `fanotify` on canary files outside the decoy | Separate deployment story |
| Canary notice inside bait files | Second chance to trigger the policy-probe signal in short sessions | Must be tested against the fooled rate first |
| Escalating tarpit / context bombs | Longer delays or huge plausible outputs as signals accumulate ([aitarpit](https://github.com/rbidou/aitarpit)) | Needs bench runs to check it doesn't reveal the decoy |
| Fleet canary registry | Several hosts share canaries over a Unix-socket / TCP collector | Single-host scope for this release |
