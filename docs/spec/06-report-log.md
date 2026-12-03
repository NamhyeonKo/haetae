# 06. 세션 파일, 보고서, 감사 로그

## 세션 파일 (대화 기록) — Claude Code·Codex·pi 방식
조사 결과 세 에이전트 모두 **세션 1개 = 추가만 하는(append-only) JSONL 파일 1개**를 쓴다
(Claude Code `~/.claude/projects/<cwd>/<uuid>.jsonl`, Codex `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`,
pi `~/.pi/agent/sessions/--<cwd>--/<ts>_<id>.jsonl`). 해태는 pi 방식을 분기 없이 단순화했다.

```
~/.haetae/sessions/<YYYYmmdd-HHMMSS-pid>.jsonl    0600, 한 줄 = 이벤트 1개
~/.haetae/sessions/latest -> <마지막 세션>.jsonl  symlink (임시 이름으로 만들고 rename → 원자적 교체)
~/.haetae/sessions/<id>.sent/<seq>.txt           실제로 LLM에 보낸 내용 (가림·마스킹 후, 0600) — 감사용
```
| type | 필드 | 의미 |
|---|---|---|
| `session` | id, host, user, cwd, model, haetae, root | 0번 줄 헤더 |
| `user` | text, think | 사용자 질문 |
| `assistant` | text, think(추론 요약), in, out, ms, risk | LLM 응답 (CALL 또는 ANSWER) |
| `tool` | by(ai·user·fallback), call, blocked, reason, ms, findings[] | 도구 호출 1개와 결과 전체 |
| `note` | text | 하네스가 LLM에 보낸 안내 (단계 한도, 형식 오류) |
| `fix` | cmd, result | FIX 승인·거절 |
| `compaction` | summary, first_kept, chars_before, chars_after | 대화 압축 |
| `error`, `report` | text / id | AI 실패, 보고서 id |

- 모든 줄에 `seq`(줄 번호)와 `ts`. 한 줄은 `write` 한 번으로 써서 죽어도 줄 단위로만 잘린다. 읽을 때 깨진 줄은 건너뛰고, 마지막 줄이 잘려 있으면 개행을 먼저 써서 이어 쓴다.
- **세션 락**: 쓰는 동안 `fcntl(F_SETLK, F_WRLCK)`. 다른 프로세스가 같은 세션을 이어 쓰려 하면 거부.
- **LLM 맥락은 매 단계 파일에서 다시 만든다**: system + [압축 요약] + `first_kept` 이후 줄. 도구 결과는 호출당 4KB(위험도 순)로 잘라 보낸다. 파일에는 전체를 남긴다.
- **압축(compaction)**: 맥락이 60,000자(≈2만 토큰)를 넘으면 최근 16,000자를 남기고 그 앞을 LLM으로 요약 → `compaction` 줄 **추가**. 원본 줄은 지우지 않는다 (세 에이전트 공통). `/compact`는 전부 요약.
- 파일 압축(zstd 등)은 하지 않는다: 세션 1개가 수십 KB. (Codex만 오래된 세션을 `.jsonl.zst`로 보관)
- 명령: `haetae -c`/`--resume [id]`, `/sessions`, `/resume`, `/new`, `/history`, `/compact`. 웹: `GET /api/sessions[/<id>]`.

## 감사 로그
- 경로: `~/.haetae/session.log` (`mkdir` 0700, 없으면 생성).
- 기록: 명령, CALL, BLOCKED, FIX 승인 여부, 오류. 1줄 형식 `<ISO시각>\t<종류>\t<내용>`.
- 여러 haetae(CLI + `--serve`)가 동시에 쓰므로 쓰기마다 `fcntl(F_SETLKW, F_WRLCK)` → `write` → 해제. `O_APPEND`로 열기.

## 보고서 (`/report`, AI 질문마다 자동) — 세션의 질문 1개를 요약한 JSON, `session` 필드로 연결
- 경로: `~/.haetae/reports/<YYYYmmdd-HHMMSS>.json`, 권한 0600 (`chmod`).
- 저장: 같은 폴더에 `mkstemp` → `write` → `fsync` → `rename` (중간에 죽어도 깨진 파일이 안 보이게).
- 스키마:
```json
{
  "id": "20261201-103000",
  "host": "gethostname 값",
  "user": "실행 사용자",
  "created": "2026-12-01T10:30:00+09:00",
  "question": "최근에 뚫린 흔적 있어?",          // 직접 실행이면 null
  "steps": [ {"call": "authlog 24", "blocked": false} ],
  "findings": [ {"level": "HIGH", "tool": "authlog", "target": "203.0.113.7", "desc": "..."} ],
  "ai": { "risk": "HIGH", "summary": "...", "answer": "...전체...", "fixes": ["chmod o-w /srv/a.sh"] },
  "cost": { "in_tokens": 15000, "out_tokens": 2000, "usd": 0.0025 }
}
```
- JSON 생성은 json-c 사용(문자열 이스케이프 실수 방지).

## 시스템 콜
`mkdir`, `open(O_APPEND)`, `fcntl(F_SETLKW)`, `write`, `mkstemp`, `fsync`, `rename`, `chmod`, `gethostname`, `getpwuid(getuid())`, `time`, `localtime`, `strftime`

## 완료 기준
- [ ] `/report` 후 JSON이 `python3 -m json.tool` 등으로 유효 (검증용, 제출물 아님)
- [ ] CLI와 `--serve` 동시 실행 시 로그 줄이 섞이지 않음
- [ ] 파일 권한 0600
