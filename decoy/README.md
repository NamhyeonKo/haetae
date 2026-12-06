# decoy/

Bait for the honeypot shell (`haetae-trap`). `template/` is copied into each decoy session as the
attacker's fake file system, so keep this README outside it.

**Every credential under `template/` is fake.** Passwords, `JWT_SECRET`, `SESSION_SECRET`, `STRIPE_KEY`
and the SQL dumps are made up to look real. `{CANARY}` is replaced per session with a canary token, so a
leaked value points back to the session that stole it. Secret scanners (GitGuardian, GitHub secret
scanning) may flag these files; they are false positives. `.gitguardian.yaml` excludes this folder.
