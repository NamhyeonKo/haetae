import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

// 백엔드: ./haetae --serve (C). 세션은 ~/.haetae/sessions/<id>.jsonl 한 줄 = 이벤트 하나.
async function api(path, body) {
  const res = await fetch(path, body ? { method: 'POST', body: JSON.stringify(body) } : undefined)
  const data = await res.json()
  if (!res.ok) throw new Error(data.error || res.statusText)
  return data
}

const LEVELS = ['HIGH', 'MEDIUM', 'LOW', 'INFO']
const Level = ({ v, small }) => (
  <span className={`lv lv-${(v || 'INFO').toLowerCase()} ${small ? 'lv-sm' : ''}`}>{v || 'INFO'}</span>
)
const splitFinding = (line) => {
  const [level, tool, target, ...rest] = line.split('\t')
  return { level, tool, target, desc: rest.join('\t') }
}
const timeOf = (ts) => (ts ? ts.slice(11, 16) : '')

/* ---------- 대화 항목 ---------- */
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
        {e.by !== 'ai' && <span className="tag">{e.by === 'fallback' ? 'AI 없이 실행' : '직접 실행'}</span>}
        <span className="counts">
          {counts[0] > 0 && <Level v="HIGH" small />}
          {counts[0] > 0 && <span>{counts[0]}</span>}
          {counts[1] > 0 && <Level v="MEDIUM" small />}
          {counts[1] > 0 && <span>{counts[1]}</span>}
          <span className="muted">{rows.length}건 · {e.ms ?? 0}ms</span>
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
      <button onClick={() => setOpen(!open)}>💭 생각 요약 {open ? '▾' : '▸'}</button>
      {open && <pre>{text.replace(/\*\*/g, '')}</pre>}
    </div>
  )
}

function Answer({ e }) {
  const body = e.text.replace(/^\s*ANSWER\s*:?\s*/, '')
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
            <div className="muted small">제안 명령 (웹에서는 실행하지 않습니다. 확인 후 서버에서 직접 실행)</div>
            {fixes.map((f) => (
              <div key={f} className="fix">
                <code>{f}</code>
                <button className="ghost" onClick={() => navigator.clipboard?.writeText(f)}>복사</button>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="meta">{timeOf(e.ts)} · {e.in + e.out} 토큰 · {(e.ms / 1000).toFixed(1)}s{e.redacted > 0 && ` · 🔒 비밀정보 ${e.redacted}개 가리고 전송`}</div>
    </div>
  )
}

function Entry({ e, showTools, openTools, toggleTool }) {
  switch (e.type) {
    case 'user':
      return (
        <div className="msg user">
          <div className="bubble">{e.text}</div>
          <div className="meta">{e.think && '💭 생각 모드 · '}{timeOf(e.ts)}</div>
        </div>
      )
    case 'assistant': {
      if (/^\s*\**\s*CALL /.test(e.text)) return e.think && showTools ? <div className="msg ai"><Think text={e.think} /></div> : null
      if (/^\s*\**\s*ANSWER/.test(e.text)) return <Answer e={e} />
      return <div className="note">AI 응답 (형식 오류): {e.text.slice(0, 120)}</div>
    }
    case 'tool':
      return showTools || e.blocked ? <ToolCard e={e} open={openTools.has(e.seq)} onToggle={() => toggleTool(e.seq)} /> : null
    case 'note':
      return showTools ? <div className="note">하네스 → AI: {e.text}</div> : null
    case 'error':
      return <div className="note err">AI 사용 불가: {e.text} — 기본 점검 결과만 표시</div>
    case 'fix':
      return <div className="note">FIX <code>{e.cmd}</code> → {e.result}</div>
    case 'compaction':
      return (
        <details className="compaction">
          <summary>⟳ 여기까지 대화 압축됨 ({e.chars_before?.toLocaleString()}자 → {e.chars_after?.toLocaleString()}자, 원본은 세션 파일에 보존)</summary>
          <pre>{e.summary}</pre>
        </details>
      )
    default:
      return null
  }
}

/* ---------- 허니팟: 지표, 세션 목록, 실시간 터미널 재생, AI 분석 ---------- */
const fmtDur = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`)
const clock = (t) => new Date(t * 1000).toLocaleTimeString('ko-KR', { hour12: false })
const EVENT_NOTE = {
  session_start: (e) => `접속 ${e.ip} · ${e.mode}${e.auth ? ' · ' + e.auth.slice(0, 40) : ' · password'}`,
  bait: (e) => `미끼 생성 ${e.intent} → ${e.file}${e.canary ? ' (카나리 ' + e.canary + ')' : ''}`,
  sudo_pw: () => 'sudo 비밀번호 입력 수집',
  download: (e) => `다운로드 시도 ${e.url}`,
  reverse_shell_attempt: (e) => `리버스 쉘 시도 ${e.target || ''}`,
  ai_signal: () => '🤖 판별 문구에 반응 (policy_probe)',
  canary_used: (e) => `🚨 카나리 사용: ${e.user} 계정으로 로그인 시도 from ${e.ip}`,
  scp: (e) => `scp/sftp 시도 ${e.upload || e.cmd}`,
  intent: (e) => `의도 추정 ${e.intent}`,
  session_end: (e) => `종료 (명령 ${e.cmds}, ${fmtDur(e.duration_s || 0)})`,
}

function Honeypot({ onAnalyze, busy }) {
  const [stats, setStats] = useState(null)
  const [list, setList] = useState([])
  const [sel, setSel] = useState(null)
  const [events, setEvents] = useState([])
  const term = useRef(null)

  useEffect(() => {
    const load = () => {
      api('/api/trap/stats').then(setStats).catch(() => {})
      api('/api/trap/sessions').then(setList).catch(() => {})
    }
    load()
    const t = setInterval(load, 2000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    if (!sel) return
    const load = () => api(`/api/trap/sessions/${sel}`).then(setEvents).catch(() => setEvents([]))
    load()
    const t = setInterval(load, 1000)
    return () => clearInterval(t)
  }, [sel])

  useEffect(() => { if (!sel && list.length) setSel(list[0].id) }, [sel, list])   // 최신 세션 자동 선택
  useEffect(() => { term.current?.scrollTo({ top: term.current.scrollHeight }) }, [events.length])

  const cur = list.find((s) => s.id === sel)
  const start = events.find((e) => e.type === 'session_start') || {}       // 프롬프트는 미끼 프로필 값으로
  const user = start.user || 'user', host = start.host || 'host'
  const shortCwd = (cwd = '') => (cwd.startsWith(`/home/${user}`) ? '~' + cwd.slice(6 + user.length) : cwd)
  const tiles = [
    ['활성 세션', stats?.active], ['오늘 세션', stats?.today], ['카나리 사용', stats?.canary], ['AI 의심 세션', stats?.ai_suspect],
  ]
  return (
    <div className="hp">
      <div className="tiles">
        {tiles.map(([k, v]) => (
          <div key={k} className="tile"><div className="muted small">{k}</div><b>{v ?? '–'}</b></div>
        ))}
        <div className="muted small tile-note">{stats && !stats.daemon && '데몬 꺼짐: 세션 파일에서 계산'}</div>
      </div>
      <div className="hp-body">
        <div className="hp-list">
          {list.map((s) => (
            <button key={s.id} className={`sess ${s.id === sel ? 'on' : ''}`} onClick={() => setSel(s.id)}>
              <div className="sess-title">
                {s.active && <span className="dot ok" />} <b className="mono">{s.ip}</b>
                {s.ai >= 2 && <span className="tag warn" title={`AI 신호 ${s.ai}/3`}>🤖 AI</span>}
                {s.intent && <span className="tag">{s.intent}</span>}
                {s.bait > 0 && <span className="tag bad">미끼 {s.bait}</span>}
                {s.canary_used > 0 && <span className="tag bad">카나리</span>}
              </div>
              <div className="muted small">{clock(s.start)} · {fmtDur(s.last - s.start)} · 명령 {s.cmds} · {s.mode}</div>
            </button>
          ))}
          {!list.length && <p className="muted small">아직 들어온 공격자가 없습니다.</p>}
        </div>
        <div className="hp-term-wrap">
          {cur ? (
            <>
              <div className="hp-head">
                <span className="mono small">{cur.id}</span>
                <span className="muted small">AI 신호 {cur.ai}/3 · 간격 {cur.gap_ms}±{cur.gap_sd}ms{cur.probe ? ' · 판별 문구 반응' : ''}</span>
                <button disabled={busy} onClick={() => onAnalyze(`허니팟 세션 ${cur.id} 분석해줘. 공격 단계(ATT&CK), AI 에이전트 여부, IOC, 대응을 알려줘.`)}>AI 분석</button>
              </div>
              <div className="term" ref={term}>
                {events.map((e, i) =>
                  e.type === 'cmd' ? (
                    <div key={i} className={e.bait ? 'bait' : e.risk ? 'risk' : ''}>
                      <span className="pr">{user}@{host}:{shortCwd(e.cwd)}$ </span>{e.cmd}
                      <span className="eng">{e.engine}{e.risk ? ' · ' + e.risk : ''}{e.bait ? ' · 미끼 읽음' : ''}</span>
                      {e.out && <pre>{e.out}</pre>}
                    </div>
                  ) : EVENT_NOTE[e.type] ? (
                    <div key={i} className={`ev ${e.type === 'canary_used' ? 'bait' : ''}`}># {clock(Math.floor(e.t / 1000))} {EVENT_NOTE[e.type](e)}</div>
                  ) : null
                )}
              </div>
            </>
          ) : (
            <div className="empty"><p className="muted">왼쪽에서 세션을 고르면 공격자가 친 명령과 가짜 출력이 실시간으로 재생됩니다.</p></div>
          )}
        </div>
      </div>
    </div>
  )
}

/* ---------- 앱 ---------- */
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
        setStatus(st)
        if (st.running && st.running !== 'pending') { setSid(st.running); setStartedAt(Date.now()) }
      })
      .catch(() => setStatus({ host: '연결 안 됨', ai: false }))
    api('/api/tools').then(setTools).catch(() => {})
    loadSessions()
  }, [loadSessions])

  useEffect(() => { if (sid) loadSession(sid).catch((e) => setError(e.message)) }, [sid, loadSession])

  // 분석 중에는 세션 파일을 0.7초마다 다시 읽어 도구 호출이 실시간으로 보이게 한다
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
      else loadSession(r.session)
    } catch (e) { setError(e.message); setInput(q) }
  }

  const runTool = async (t) => {
    const args = t.name === 'hash' ? ['check', dir] : t.noargs ? [] : [dir]
    setBusyTool(t.name)
    setError('')
    try {
      const r = await api('/api/run', { tool: t.name, args, session: sid || undefined })
      if (r.session !== sid) setSid(r.session)
      const s = await loadSession(r.session)
      const last = [...s.entries].reverse().find((e) => e.type === 'tool')
      if (last) setOpenTools((o) => new Set(o).add(last.seq))   // 방금 실행한 결과는 펼쳐서 보여준다
      loadSessions()
    } catch (e) { setError(e.message) } finally { setBusyTool('') }
  }

  // 허니팟 화면의 AI 분석 버튼: 새 대화에서 질문하고 채팅 화면으로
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
        <div className="brand">해태 <small>서버 보안 분석</small></div>
        <div className="views">
          <button className={`ghost ${view === 'chat' ? 'on' : ''}`} onClick={() => setView('chat')}>분석</button>
          <button className={`ghost ${view === 'trap' ? 'on' : ''}`} onClick={() => setView('trap')}>🍯 허니팟</button>
        </div>
        <button className="new" onClick={() => { setSid(null); setEntries([]); setRunning(false) }} disabled={running}>
          + 새 대화
        </button>
        <div className="sessions">
          {sessions.map((s) => (
            <button key={s.id} className={`sess ${s.id === sid ? 'on' : ''}`} onClick={() => setSid(s.id)} disabled={running && s.id !== sid}>
              <div className="sess-title">{s.risk && <Level v={s.risk} small />} {s.title || '직접 점검'}</div>
              <div className="muted small">{s.started?.slice(5, 16).replace('T', ' ')} · 질문 {s.questions} · 도구 {s.tools}</div>
            </button>
          ))}
          {!sessions.length && <p className="muted small">아직 세션이 없습니다.</p>}
        </div>
      </aside>

      <main className="main">
        <header className="top">
          <div>
            <b>{status?.host ?? '…'}</b>{' '}
            <span className={`dot ${status?.ai ? 'ok' : ''}`} /> {status?.ai ? 'AI 연결됨' : 'AI 없음 (점검만)'}
            {status?.demo_root && <span className="tag warn">시연 모드: {status.demo_root}</span>}
          </div>
          <div className="top-right">
            {sid && <span className="muted small mono">{sid} · ${cost.toFixed(4)}</span>}
            {view === 'chat' && (
              <label className="switch">
                <input type="checkbox" checked={showTools} onChange={(e) => setShowTools(e.target.checked)} /> 도구 호출 보기
              </label>
            )}
          </div>
        </header>

        {view === 'trap' && <Honeypot onAnalyze={analyzeTrap} busy={running} />}
        {view === 'chat' && <>
        <section className="chat">
          {!entries.length && !running && (
            <div className="empty">
              <h2>무엇을 점검할까요?</h2>
              <p className="muted">AI는 읽기 전용 점검 도구만 호출할 수 있고, 시스템을 바꾸는 명령은 제안만 합니다.</p>
              {['이 서버 최근에 뚫린 흔적 있어?', '재부팅 후에도 남는 백도어가 있는지 봐줘', '외부와 이상하게 통신하는 프로세스 있어?'].map((q) => (
                <button key={q} className="suggest" onClick={() => setInput(q)}>{q}</button>
              ))}
            </div>
          )}
          {entries.map((e) => (
            <Entry key={e.seq} e={e} showTools={showTools} openTools={openTools} toggleTool={toggleTool} />
          ))}
          {running && (
            <div className="running">
              <span className="spinner" /> {think ? 'AI 생각 중' : 'AI 분석 중'}… {Math.max(0, (now - startedAt) / 1000).toFixed(0)}s
              <span className="muted small"> 도구 호출이 끝날 때마다 위에 나타납니다</span>
            </div>
          )}
          <div ref={bottom} />
        </section>

        {error && <div className="error">{error}</div>}

        {toolPanel && (
          <section className="tools">
            <label className="small">경로 인자 <input className="mono" value={dir} onChange={(e) => setDir(e.target.value)} /></label>
            <div className="chips">
              {tools.filter((t) => t.name !== 'view' && !t.local).map((t) => (
                <button key={t.name} className="chip" title={t.help} disabled={!!busyTool || running} onClick={() => runTool(t)}>
                  {busyTool === t.name ? '⏳ ' : ''}{t.name}{!t.noargs && <span className="muted"> {t.name === 'hash' ? 'check ' : ''}경로</span>}
                </button>
              ))}
            </div>
          </section>
        )}

        <footer className="composer">
          <button className={`ghost ${toolPanel ? 'on' : ''}`} onClick={() => setToolPanel(!toolPanel)} title="점검 도구 직접 실행">🛠 도구</button>
          <textarea
            rows={1}
            placeholder={running ? 'AI가 분석 중입니다…' : '질문을 입력하세요 (Enter 전송, Shift+Enter 줄바꿈)'}
            value={input}
            disabled={running}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send() } }}
          />
          <label className={`switch think ${think ? 'on' : ''}`} title="더 깊이 추론하고 생각 요약을 보여줍니다 (느리고 비용이 조금 더 듭니다)">
            <input type="checkbox" checked={think} onChange={(e) => setThink(e.target.checked)} /> 💭 생각 모드
          </label>
          <button onClick={send} disabled={running || !input.trim()}>보내기</button>
        </footer>
        </>}
      </main>
    </div>
  )
}

createRoot(document.getElementById('root')).render(<App />)
