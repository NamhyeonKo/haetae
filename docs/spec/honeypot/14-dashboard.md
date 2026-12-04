# 14. React dashboard (honeypot)

## Screen
1. **Top tiles**: active sessions, sessions today, bait username login attempts, suspected AI sessions (`/api/trap/stats`, polled every 2 s)
2. **Session list**: IP, start time, dwell time, intent badge, 🤖 AI badge
3. **Live terminal replay**: the selected session's commands and fake output in a terminal look (polled every 1 s). Bait access lines are highlighted
4. **AI analysis button**: asks "analyse this session" through `/api/ask` → result card + FIX proposals (never run from the dashboard, copy only)

## Done criteria
- [ ] During a demo, an attacker's command shows on the dashboard within 1–2 s
- [ ] A session replays from the start
