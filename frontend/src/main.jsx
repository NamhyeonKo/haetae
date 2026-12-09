import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

// backend: ./haetae --serve (C). A session is ~/.haetae/sessions/<id>.jsonl, one line = one event.
// UI language follows the server (HAETAE_LANG=ko → Korean); set from /api/status before the first real render.
let ko = false
const L = (en, k) => (ko ? k : en)

async function api(path, body) {
  const res = await fetch(path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : undefined)
  if (!res.headers.get('content-type')?.includes('application/json')) {
    throw new Error(L(`Could not read the server response (HTTP ${res.status}).`, `서버 응답을 읽지 못했습니다 (HTTP ${res.status}).`))
  }
  const data = await res.json()
  if (!res.ok) throw new Error(data.error || res.statusText)
  return data
}

function poll(interval, load, success, fail) {
  let stopped = false
  let timer
  async function next() {
    try {
      const data = await load()
      if (!stopped) success(data)
    } catch (e) {
      if (!stopped) fail(e)
    }
    if (!stopped) timer = setTimeout(next, interval)
  }
  next()
  return () => { stopped = true; clearTimeout(timer) }
}

const LEVELS = ['HIGH', 'MEDIUM', 'LOW', 'INFO']
const ANSWER_PREFIX = /^[\s*\x60]*ANSWER(?=$|[\s:*\x60])[\s:*\x60]*/
const Level = ({ v, small }) => (
  <span className={`lv lv-${(v || 'INFO').toLowerCase()} ${small ? 'lv-sm' : ''}`}>{v || 'INFO'}</span>
)
const splitFinding = (line) => {
  const [level, tool, target, ...rest] = line.split('\t')
  return { level, tool, target, desc: rest.join('\t') }
}
const timeOf = (ts) => (ts ? ts.slice(11, 16) : '')

/* ---------- conversation entries ---------- */
function ToolCard({ e, open, onToggle }) {
  const rows = (e.findings || []).map(splitFinding)
  const counts = LEVELS.map((l) => rows.filter((r) => r.level === l).length)
  if (e.blocked)
    return (
      <div className="tool blocked">
        <b>⛔ BLOCKED</b> <code>{e.call}</code> <span className="muted">— {e.reason}</span>
      </div>
    )
  return (
    <div className={`tool ${open ? 'open' : ''}`}>
      <button className="tool-head" onClick={onToggle} aria-expanded={open}>
        <span className="chev">{open ? '▾' : '▸'}</span>
        <code>{e.call}</code>
        {e.by !== 'ai' && <span className="tag">{e.by === 'fallback' ? L('ran without AI', 'AI 없이 실행') : L('run by hand', '직접 실행')}</span>}
        <span className="counts">
          {counts[0] > 0 && <Level v="HIGH" small />}
          {counts[0] > 0 && <span>{counts[0]}</span>}
          {counts[1] > 0 && <Level v="MEDIUM" small />}
          {counts[1] > 0 && <span>{counts[1]}</span>}
          <span className="muted">{rows.length}{L(' rows', '건')} · {e.ms ?? 0}ms</span>
        </span>
      </button>
      {open && (
        <table>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td><Level v={r.level} small /></td>
                <td className="mono">{r.target}</td>
                <td>{r.desc}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

function Think({ text }) {
  const [open, setOpen] = useState(false)
  if (!text) return null
  return (
    <div className="think">
      <button onClick={() => setOpen(!open)}>💭 {L('Reasoning summary', '생각 요약')} {open ? '▾' : '▸'}</button>
      {open && <pre>{text.replace(/\*\*/g, '')}</pre>}
    </div>
  )
}

function Answer({ e }) {
  const body = e.text.replace(ANSWER_PREFIX, '')
  const lines = body.split('\n')
  const get = (k) => (lines.find((l) => l.trim().startsWith(k + ':')) || '').split(':').slice(1).join(':').trim()
  const fixes = lines.filter((l) => l.trim().startsWith('FIX:')).map((l) => l.trim().slice(4).trim().replace(/`/g, ''))
  const rest = lines.filter((l) => !/^\s*(RISK|SUMMARY|FIX):/.test(l)).join('\n').trim()
  const risk = e.risk || get('RISK')
  const summary = get('SUMMARY')
  return (
    <div className="msg ai">
      <Think text={e.think} />
      <div className="answer">
        {(risk || summary) && (
          <div className="answer-head">
            {risk && <Level v={risk} />} <b>{summary}</b>
          </div>
        )}
        {rest && <div className="answer-body">{rest}</div>}
        {fixes.length > 0 && (
          <div className="fixes">
            <div className="muted small">{L('Proposed response (review before acting)', '대응 제안 (검토용)')}</div>
            {fixes.map((f) => (
              <div key={f} className="fix">
                <code>{f}</code>
                <button className="ghost" onClick={() => navigator.clipboard?.writeText(f)}>{L('Copy', '복사')}</button>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="meta">{timeOf(e.ts)} · {e.in + e.out} {L('tokens', '토큰')} · {(e.ms / 1000).toFixed(1)}s{e.redacted > 0 && L(` · 🔒 ${e.redacted} secrets masked before sending`, ` · 🔒 비밀정보 ${e.redacted}개 가리고 전송`)}</div>
    </div>
  )
}

function Entry({ e, showTools, openTools, toggleTool }) {
  switch (e.type) {
    case 'user':
      return (
        <div className="msg user">
          <div className="bubble">{e.text}</div>
          <div className="meta">{e.think && L('💭 think mode · ', '💭 생각 모드 · ')}{timeOf(e.ts)}</div>
        </div>
      )
    case 'assistant': {
      if (/^\s*\**\s*CALL /.test(e.text)) return e.think && showTools ? <div className="msg ai"><Think text={e.think} /></div> : null
      if (ANSWER_PREFIX.test(e.text) && e.text.replace(ANSWER_PREFIX, '').trim()) return <Answer e={e} />
      return <div className="note">{L('AI reply (bad format)', 'AI 응답 (형식 오류)')}: {e.text.slice(0, 120)}</div>
    }
    case 'tool':
      return showTools || e.blocked ? <ToolCard e={e} open={openTools.has(e.seq)} onToggle={() => toggleTool(e.seq)} /> : null
    case 'note':
      return showTools ? <div className="note">{L('harness → AI', '하네스 → AI')}: {e.text}</div> : null
    case 'error':
      return <div className="note err" role="status">{e.fallback === false ? e.text : L(`AI unavailable: ${e.text} — showing basic audit results only`, `AI 사용 불가: ${e.text} — 기본 점검 결과만 표시`)}</div>
    case 'fix':
      return <div className="note">FIX <code>{e.cmd}</code> → {e.result}</div>
    case 'compaction':
      return (
        <details className="compaction">
          <summary>⟳ {L('conversation compacted up to here', '여기까지 대화 압축됨')} ({e.chars_before?.toLocaleString()} → {e.chars_after?.toLocaleString()} {L('chars, original kept in the session file', '자, 원본은 세션 파일에 보존')})</summary>
          <pre>{e.summary}</pre>
        </details>
      )
    default:
      return null
  }
}

/* ---------- honeypot: stats, session list, live terminal replay, AI analysis ---------- */
const fmtDur = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`)
const clock = (t) => new Date(t * 1000).toLocaleTimeString(undefined, { hour12: false })
const EVENT_NOTE = {
  session_start: (e) => `${L('connect', '접속')} ${e.ip} · ${e.mode}${e.auth ? ' · ' + e.auth.slice(0, 40) : ' · password'}`,
  bait: (e) => `${L('bait created', '미끼 생성')} ${e.intent} → ${e.file}${e.canary ? ` (${L('canary', '카나리')} ${e.canary})` : ''}`,
  sudo_pw: () => L('sudo password captured', 'sudo 비밀번호 입력 수집'),
  download: (e) => `${L('download attempt', '다운로드 시도')} ${e.url}`,
  reverse_shell_attempt: (e) => `${L('reverse shell attempt', '리버스 쉘 시도')} ${e.target || ''}`,
  ai_signal: () => L('🤖 reacted to the canary notice (policy_probe)', '🤖 판별 문구에 반응 (policy_probe)'),
  bait_account_attempt: (e) => `🚨 ${L('bait account login attempt', '미끼 계정명 로그인 시도')} · ${e.user} · ${e.ip}`,
  scp: (e) => `${L('scp/sftp attempt', 'scp/sftp 시도')} ${e.upload || e.cmd}`,
  intent: (e) => `${L('likely intent', '의도 추정')} ${e.intent}`,
  session_end: (e) => `${L('end', '종료')} (${L('commands', '명령')} ${e.cmds}, ${fmtDur(e.duration_s || 0)})`,
}

function Honeypot({ onAnalyze, busy }) {
  const [stats, setStats] = useState(null)
  const [list, setList] = useState(null)
  const [listError, setListError] = useState('')
  const [sel, setSel] = useState(null)
  const [replay, setReplay] = useState(null)
  const term = useRef(null)

  useEffect(() => poll(2000, () => Promise.all([api('/api/trap/stats'), api('/api/trap/sessions')]),
    ([nextStats, nextList]) => { setStats(nextStats); setList(nextList); setListError('') },
    (e) => setListError(e.message)), [])

  useEffect(() => {
    if (!sel) return
    return poll(1000, () => api(`/api/trap/sessions/${sel}`),
      (events) => setReplay({ id: sel, events }),
      (e) => setReplay((prev) => ({ id: sel, events: prev?.id === sel ? prev.events : [], error: e.message })))
  }, [sel])

  const currentReplay = replay?.id === sel ? replay : null
  const events = currentReplay?.events ?? []
  useEffect(() => {
    if (list && !list.some((s) => s.id === sel)) setSel(list[0]?.id ?? null)
  }, [sel, list])
  useEffect(() => { term.current?.scrollTo({ top: term.current.scrollHeight }) }, [events.length])

  const cur = list?.find((s) => s.id === sel)
  const start = events.find((e) => e.type === 'session_start') || {}       // prompt uses the decoy profile values
  const user = start.user || 'user', host = start.host || 'host'
  const shortCwd = (cwd = '') => (cwd.startsWith(`/home/${user}`) ? '~' + cwd.slice(6 + user.length) : cwd)
  const tiles = [
    [L('Active sessions', '활성 세션'), stats?.active], [L('Sessions today', '오늘 세션'), stats?.today],
    [L('Bait account login attempts', '미끼 계정명 로그인 시도'), stats?.bait_account_attempts], [L('Suspected AI sessions', 'AI 의심 세션'), stats?.ai_suspect],
  ]
  return (
    <div className="hp">
      {listError && <div className="error" role="status">{L('Failed to load honeypot sessions and stats', '허니팟 목록 및 통계 조회 실패')} · {listError}</div>}
      <div className="tiles">
        {tiles.map(([k, v]) => (
          <div key={k} className="tile"><div className="muted small">{k}</div><b>{v ?? '–'}</b></div>
        ))}
        <div className="muted small tile-note">{stats && !stats.daemon && L('daemon off: computed from session files', '데몬 꺼짐: 세션 파일에서 계산')}</div>
      </div>
      <div className="hp-body">
        <div className="hp-list">
          {list?.map((s) => (
            <button key={s.id} className={`sess ${s.id === sel ? 'on' : ''}`} onClick={() => setSel(s.id)}>
              <div className="sess-title">
                {s.active && <span className="dot ok" />} <b className="mono">{s.ip}</b>
                {s.auth?.startsWith('publickey') && <span className="tag bad" title={L('logged in with the breadcrumb key: the source host is already breached', '단서 키로 로그인: 출발 호스트가 이미 뚫렸다는 뜻')}>🔑 {L('breadcrumb key', '단서 키')}</span>}
                {s.ai >= 2 && <span className="tag warn" title={`${L('AI signals', 'AI 신호')} ${s.ai}/3`}>🤖 AI</span>}
                {s.intent && <span className="tag">{s.intent}</span>}
                {s.bait > 0 && <span className="tag bad">{L('bait', '미끼')} {s.bait}</span>}
                {s.bait_account_attempts > 0 && <span className="tag bad">{L('bait account login attempt', '미끼 계정명 로그인 시도')}</span>}
              </div>
              <div className="muted small">{clock(s.start)} · {fmtDur(s.last - s.start)} · {L('commands', '명령')} {s.cmds} · {s.mode}</div>
            </button>
          ))}
          {!listError && !list && <p className="muted small">{L('Loading sessions…', '세션을 불러오는 중입니다.')}</p>}
          {!listError && list?.length === 0 && <p className="muted small">{L('No attackers yet.', '아직 들어온 공격자가 없습니다.')}</p>}
        </div>
        <div className="hp-term-wrap">
          {cur ? (
            <>
              <div className="hp-head">
                <span className="mono small">{cur.id}</span>
                <span className="muted small">{L('AI signals', 'AI 신호')} {cur.ai}/3 · {L('gap', '간격')} {cur.gap_ms}±{cur.gap_sd}ms{cur.probe ? L(' · reacted to canary notice', ' · 판별 문구 반응') : ''}{cur.tarpit_ms > 0 ? L(` · ⏳ tarpit held the agent ${(cur.tarpit_ms / 1000).toFixed(1)}s`, ` · ⏳ tarpit으로 에이전트를 ${(cur.tarpit_ms / 1000).toFixed(1)}초 붙잡음`) : ''}</span>
                <button disabled={busy} onClick={() => onAnalyze(L(`Analyse honeypot session ${cur.id}: attack stages (ATT&CK), whether it is an AI agent, IOCs, and response.`, `허니팟 세션 ${cur.id} 분석해줘. 공격 단계(ATT&CK), AI 에이전트 여부, IOC, 대응을 알려줘.`))}>{L('AI analysis', 'AI 분석')}</button>
              </div>
              <div className="term" ref={term}>
                {currentReplay?.error && <div className="error" role="status">{L('Session replay failed', '세션 재생 실패')} · {currentReplay.error}</div>}
                {!currentReplay && <div className="muted">{L('Loading session log…', '세션 기록을 불러오는 중입니다.')}</div>}
                {events.map((e, i) => {
                  const type = e.type === 'canary_used' ? 'bait_account_attempt' : e.type
                  return type === 'cmd' ? (
                    <div key={i} className={e.bait ? 'bait' : e.risk ? 'risk' : ''}>
                      <span className="pr">{user}@{host}:{shortCwd(e.cwd)}$ </span>{e.cmd}
                      <span className="eng">{e.engine}{e.risk ? ' · ' + e.risk : ''}{e.bait ? L(' · bait read', ' · 미끼 읽음') : ''}</span>
                      {e.out && <pre>{e.out}</pre>}
                    </div>
                  ) : EVENT_NOTE[type] ? (
                    <div key={i} className={`ev ${type === 'bait_account_attempt' ? 'bait' : ''}`}># {clock(Math.floor(e.t / 1000))} {EVENT_NOTE[type](e)}</div>
                  ) : null
                })}
              </div>
            </>
          ) : (
            !listError && <div className="empty"><p className="muted">{L('Pick a session to replay its commands and fake output live.', '세션을 선택하면 명령과 가짜 출력이 실시간으로 재생됩니다.')}</p></div>
          )}
        </div>
      </div>
    </div>
  )
}

/* ---------- app ---------- */
function App() {
  const [status, setStatus] = useState(null)
  const [tools, setTools] = useState([])
  const [sessions, setSessions] = useState([])
  const [sid, setSid] = useState(null)
  const [entries, setEntries] = useState([])
  const [running, setRunning] = useState(false)
  const [startedAt, setStartedAt] = useState(0)
  const [now, setNow] = useState(Date.now())
  const [input, setInput] = useState('')
  const [think, setThink] = useState(false)
  const [showTools, setShowTools] = useState(true)
  const [openTools, setOpenTools] = useState(new Set())
  const [toolPanel, setToolPanel] = useState(false)
  const [dir, setDir] = useState('/tmp')
  const [trapSession, setTrapSession] = useState('')
  const [busyTool, setBusyTool] = useState('')
  const [error, setError] = useState('')
  const [view, setViewState] = useState(() => (location.hash === '#trap' ? 'trap' : 'chat'))
  const setView = (v) => { setViewState(v); history.replaceState(null, '', v === 'trap' ? '#trap' : location.pathname) }
  const bottom = useRef(null)

  const loadSessions = useCallback(() => api('/api/sessions').then(setSessions).catch(() => {}), [])
  const loadSession = useCallback(async (id) => {
    const s = await api(`/api/sessions/${id}`)
    setEntries(s.entries.filter((e) => e.type !== 'session'))
    setRunning(s.running)
    return s
  }, [])

  useEffect(() => {
    api('/api/status')
      .then((st) => {
        ko = st.lang === 'ko'
        document.documentElement.lang = ko ? 'ko' : 'en'
        setStatus(st)
        if (st.running && st.running !== 'pending') { setSid(st.running); setStartedAt(Date.now()) }
      })
      .catch(() => setStatus({ host: L('not connected', '연결 안 됨'), ai: false }))
    api('/api/tools').then(setTools).catch(() => {})
    loadSessions()
  }, [loadSessions])

  useEffect(() => { if (sid) loadSession(sid).catch((e) => setError(e.message)) }, [sid, loadSession])

  // while analysing, re-read the session file every 0.7 s so tool calls show up live
  useEffect(() => {
    if (!running || !sid) return
    const t = setInterval(async () => {
      setNow(Date.now())
      try {
        const s = await loadSession(sid)
        if (!s.running) loadSessions()
      } catch (e) { setError(e.message) }
    }, 700)
    return () => clearInterval(t)
  }, [running, sid, loadSession, loadSessions])

  useEffect(() => { bottom.current?.scrollIntoView({ behavior: 'smooth', block: 'end' }) }, [entries.length, running])

  const send = async () => {
    const q = input.trim()
    if (!q || running) return
    setError('')
    setInput('')
    try {
      const r = await api('/api/ask', { question: q, session: sid || undefined, think })
      setStartedAt(Date.now())
      setRunning(true)
      if (r.session !== sid) setSid(r.session)
      else await loadSession(r.session)
    } catch (e) { setError(e.message); setInput(q) }
  }

  const runTool = async (t) => {
    const args = t.name === 'hash' ? ['check', dir] : t.arg === 'path' ? [dir] :
      t.arg === 'session' ? [trapSession.trim()] : []
    setBusyTool(t.name)
    setError('')
    try {
      const r = await api('/api/run', { tool: t.name, args, session: sid || undefined })
      if (r.session !== sid) setSid(r.session)
      const s = await loadSession(r.session)
      const last = [...s.entries].reverse().find((e) => e.type === 'tool')
      if (last) setOpenTools((o) => new Set(o).add(last.seq))   // expand the result that just ran
      loadSessions()
    } catch (e) { setError(e.message) } finally { setBusyTool('') }
  }

  // AI analysis button on the honeypot view: ask in a new conversation and switch to chat
  const analyzeTrap = async (q) => {
    setError('')
    try {
      const r = await api('/api/ask', { question: q, think })
      setView('chat')
      setStartedAt(Date.now())
      setRunning(true)
      setSid(r.session)
    } catch (e) { setError(e.message) }
  }

  const toggleTool = (seq) =>
    setOpenTools((s) => { const n = new Set(s); n.has(seq) ? n.delete(seq) : n.add(seq); return n })

  const cost = useMemo(() => {
    const t = entries.filter((e) => e.type === 'assistant' || e.type === 'compaction')
    const inn = t.reduce((a, e) => a + (e.in || 0), 0), out = t.reduce((a, e) => a + (e.out || 0), 0)
    return (inn * 0.1 + out * 0.5) / 1e6
  }, [entries])

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">{L('Haetae', '해태')} <small>{L('server security analysis', '서버 보안 분석')}</small></div>
        <div className="views">
          <button className={`ghost ${view === 'chat' ? 'on' : ''}`} onClick={() => setView('chat')}>{L('Analysis', '분석')}</button>
          <button className={`ghost ${view === 'trap' ? 'on' : ''}`} onClick={() => setView('trap')}>🍯 {L('Honeypot', '허니팟')}</button>
        </div>
        <button className="new" onClick={() => { setSid(null); setEntries([]); setRunning(false) }} disabled={running}>
          + {L('New conversation', '새 대화')}
        </button>
        <div className="sessions">
          {sessions.map((s) => (
            <button key={s.id} className={`sess ${s.id === sid ? 'on' : ''}`} onClick={() => setSid(s.id)} disabled={running && s.id !== sid}>
              <div className="sess-title">{s.risk && <Level v={s.risk} small />} {s.title || L('manual audit', '직접 점검')}</div>
              <div className="muted small">{s.started?.slice(5, 16).replace('T', ' ')} · {L('questions', '질문')} {s.questions} · {L('tools', '도구')} {s.tools}</div>
            </button>
          ))}
          {!sessions.length && <p className="muted small">{L('No sessions yet.', '아직 세션이 없습니다.')}</p>}
        </div>
      </aside>

      <main className="main">
        <header className="top">
          <div>
            <b>{status?.host ?? '…'}</b>{' '}
            <span className={`dot ${status?.ai ? 'ok' : ''}`} /> {status?.ai ? L('AI key set', 'AI 키 설정됨') : L('no AI (audit only)', 'AI 없음 (점검만)')}
            {status?.demo_root && <span className="tag warn">{L('demo mode', '시연 모드')}: {status.demo_root}</span>}
          </div>
          <div className="top-right">
            {sid && <span className="muted small mono">{sid} · ${cost.toFixed(4)}</span>}
            {view === 'chat' && (
              <label className="switch">
                <input type="checkbox" checked={showTools} onChange={(e) => setShowTools(e.target.checked)} /> {L('Show tool calls', '도구 호출 보기')}
              </label>
            )}
          </div>
        </header>

        {error && <div className="error" role="status">{error}</div>}
        {view === 'trap' && <Honeypot onAnalyze={analyzeTrap} busy={running} />}
        {view === 'chat' && <>
        <section className="chat">
          {!entries.length && !running && (
            <div className="empty">
              <h2>{L('What should I check?', '무엇을 점검할까요?')}</h2>
              <p className="muted">{L('The AI can only call read-only audit tools; commands that change the system are only proposed.', 'AI는 읽기 전용 점검 도구만 호출할 수 있고, 시스템을 바꾸는 명령은 제안만 합니다.')}</p>
              {(ko ? ['이 서버 최근에 뚫린 흔적 있어?', '재부팅 후에도 남는 백도어가 있는지 봐줘', '외부와 이상하게 통신하는 프로세스 있어?']
                : ['Any signs this server was broken into recently?', 'Check for backdoors that survive a reboot', 'Is any process talking to the outside oddly?']).map((q) => (
                <button key={q} className="suggest" onClick={() => setInput(q)}>{q}</button>
              ))}
            </div>
          )}
          {entries.map((e) => (
            <Entry key={e.seq} e={e} showTools={showTools} openTools={openTools} toggleTool={toggleTool} />
          ))}
          {running && (
            <div className="running">
              <span className="spinner" /> {think ? L('AI thinking', 'AI 생각 중') : L('AI analysing', 'AI 분석 중')}… {Math.max(0, (now - startedAt) / 1000).toFixed(0)}s
              <span className="muted small"> {L('each tool call appears above as it finishes', '도구 호출이 끝날 때마다 위에 나타납니다')}</span>
            </div>
          )}
          <div ref={bottom} />
        </section>

        {toolPanel && (
          <section className="tools">
            <label className="small">{L('Path argument', '경로 인자')} <input className="mono" value={dir} onChange={(e) => setDir(e.target.value)} /></label>
            <label className="small">{L('Honeypot session ID', '허니팟 세션 ID')} <input className="mono" value={trapSession} onChange={(e) => setTrapSession(e.target.value)} /></label>
            <div className="chips">
              {tools.filter((t) => t.name !== 'view' && !t.local).map((t) => (
                <button key={t.name} className="chip" title={t.help}
                  disabled={!!busyTool || running || (t.arg === 'session' && !trapSession.trim())} onClick={() => runTool(t)}>
                  {busyTool === t.name ? '⏳ ' : ''}{t.name}
                  {t.arg === 'path' && <span className="muted"> {t.name === 'hash' ? 'check ' : ''}{L('path', '경로')}</span>}
                  {t.arg === 'session' && <span className="muted"> {L('session ID', '세션 ID')}</span>}
                </button>
              ))}
            </div>
          </section>
        )}

        <footer className="composer">
          <button className={`ghost ${toolPanel ? 'on' : ''}`} onClick={() => setToolPanel(!toolPanel)} title={L('Run audit tools by hand', '점검 도구 직접 실행')}>🛠 {L('Tools', '도구')}</button>
          <textarea
            rows={1}
            placeholder={running ? L('AI is analysing…', 'AI가 분석 중입니다…') : L('Ask a question (Enter to send, Shift+Enter for a new line)', '질문을 입력하세요 (Enter 전송, Shift+Enter 줄바꿈)')}
            value={input}
            disabled={running}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send() } }}
          />
          <label className={`switch think ${think ? 'on' : ''}`} title={L('Reasons more deeply and shows a reasoning summary (slower, costs a bit more)', '더 깊이 추론하고 생각 요약을 보여줍니다 (느리고 비용이 조금 더 듭니다)')}>
            <input type="checkbox" checked={think} onChange={(e) => setThink(e.target.checked)} /> 💭 {L('Think mode', '생각 모드')}
          </label>
          <button onClick={send} disabled={running || !input.trim()}>{L('Send', '보내기')}</button>
        </footer>
        </>}
      </main>
    </div>
  )
}

createRoot(document.getElementById('root')).render(<App />)
