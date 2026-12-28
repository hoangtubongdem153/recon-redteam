import { useCallback, useEffect, useRef, useState } from 'react'
import ObservationBrowser from './ObservationBrowser'
import ReportViewer from './ReportViewer'
import FindingBrowser from './FindingBrowser'
import NucleiConfig from './NucleiConfig'

export type Policy = {
  max_hosts: number; max_urls: number; max_web_origins: number; max_port_hosts: number
  http_rate_per_second: number; path_rate_per_second: number; port_rate_per_second: number
  katana_max_pages_per_domain: number; katana_crawl_minutes: number; katana_max_response_kb: number
  nuclei_timeout_minutes: number
  allow_port_scan: boolean; allow_service_scan: boolean; allow_path_scan: boolean; allow_nuclei: boolean
  nuclei_mode: 'preset' | 'default' | 'manual'; nuclei_presets: string[]
  nuclei_advanced: { headless: boolean; oast: boolean; code: boolean; dast: boolean }
  nuclei_template_ids: string[]; excluded_path_prefixes: string[]
}
type Project = {
  id: string; name: string; root_domain: string; allow_domains: string[]
  deny_domains: string[]; allow_ips: string[]; policy: Policy; active: boolean; created_at: string
}
type Stage = { status: string; detail: string; count: number }
type Scan = {
  id: string; project_id: string; profile: string; state: string; stage: string
  coverage: Record<string, Stage>; error: string | null; created_at: string
  started_at: string | null; finished_at: string | null; cancel_requested: boolean
  counts?: Record<string, number>; subdomain_count?: number; finding_count?: number
}
type Finding = {
  id: string; asset: string; title: string; severity: string; confidence: string
  source: string; description: string; evidence: Record<string, unknown>
}
type Change = { type: string; asset: string }
type Changes = { previous_scan_id: string | null; added: Change[]; removed: Change[] }
type Schedule = { id: string; profile: string; interval_minutes: number; enabled: boolean; next_run_at: string }
type Artifact = { name: string; size: number }
type MetricKey = 'domain' | 'http.origin' | 'historical_url' | 'http.discovered_url' | 'http.endpoint' | 'network.port' | 'risks'

const defaultPolicy: Policy = {
  max_hosts: 500, max_urls: 2000, max_web_origins: 40, max_port_hosts: 20,
  http_rate_per_second: 5, path_rate_per_second: 2, port_rate_per_second: 100,
  katana_max_pages_per_domain: 150, katana_crawl_minutes: 10, katana_max_response_kb: 1024,
  nuclei_timeout_minutes: 120,
  allow_port_scan: false, allow_service_scan: false, allow_path_scan: false, allow_nuclei: false,
  nuclei_mode: 'preset', nuclei_presets: ['technology', 'exposure', 'misconfiguration', 'vulnerability'],
  nuclei_advanced: { headless: false, oast: false, code: false, dast: false },
  nuclei_template_ids: [], excluded_path_prefixes: ['/logout', '/signout', '/delete', '/checkout'],
}

async function api<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch('/api' + path, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...init.headers },
  })
  if (!response.ok) {
    let detail = response.statusText
    try { detail = (await response.json()).detail || detail } catch { /* response may be empty */ }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail))
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

function date(value?: string | null) {
  return value ? new Date(value).toLocaleString('vi-VN') : '—'
}

function splitLines(value: string) {
  return value.split(/[\n,]/).map(x => x.trim()).filter(Boolean)
}

function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem('recon-token') || '')
  const [tokenDraft, setTokenDraft] = useState('')
  const [projects, setProjects] = useState<Project[]>([])
  const [projectId, setProjectId] = useState('')
  const [scans, setScans] = useState<Scan[]>([])
  const [scanId, setScanId] = useState('')
  const [loadedScan, setScan] = useState<Scan | null>(null)
  const loadScanSequence = useRef(0)
  const [profile, setProfile] = useState('standard')
  const [findings, setFindings] = useState<Finding[]>([])
  const [changes, setChanges] = useState<Changes | null>(null)
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [artifacts, setArtifacts] = useState<Artifact[]>([])
  const [assetsKind, setAssetsKind] = useState('all')
  const [detail, setDetail] = useState<MetricKey | null>(null)
  const [view, setView] = useState<'overview' | 'assets' | 'risks' | 'schedule' | 'report'>('overview')
  const [showNew, setShowNew] = useState(false)
  const [showEdit, setShowEdit] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const project = projects.find(p => p.id === projectId)
  const scan = loadedScan?.id === scanId ? loadedScan : null
  const nucleiFindings = findings.filter(item => item.source === 'nuclei')
  const coverageGaps = scan ? Object.entries(scan.coverage).filter(([name, stage]) =>
    ['failed', 'partial'].includes(stage.status) ||
    (scan.profile === 'deep' && ['naabu', 'nmap', 'nuclei'].includes(name) && stage.status === 'skipped')
  ) : []

  const loadProjects = useCallback(async () => {
    if (!token) return
    try {
      const items = await api<Project[]>('/projects', token)
      setProjects(items)
      setProjectId(current => current || items[0]?.id || '')
      setError('')
    } catch (err) { setError((err as Error).message) }
  }, [token])

  const loadScans = useCallback(async () => {
    if (!token || !projectId) return
    try {
      const items = await api<Scan[]>(`/projects/${projectId}/scans`, token)
      setScans(items)
      setScanId(current => items.some(x => x.id === current) ? current : items[0]?.id || '')
    } catch (err) { setError((err as Error).message) }
  }, [token, projectId])

  const loadScan = useCallback(async () => {
    if (!token || !scanId) return
    const sequence = ++loadScanSequence.current
    try {
      const [detail, risk, delta, files] = await Promise.all([
        api<Scan>(`/scans/${scanId}`, token),
        api<Finding[]>(`/scans/${scanId}/findings`, token),
        api<Changes>(`/scans/${scanId}/changes`, token),
        api<Artifact[]>(`/scans/${scanId}/artifacts`, token),
      ])
      if (sequence !== loadScanSequence.current) return
      setScan(detail); setFindings(risk); setChanges(delta); setArtifacts(files)
    } catch (err) { setError((err as Error).message) }
  }, [token, scanId])

  useEffect(() => { void loadProjects() }, [loadProjects])
  useEffect(() => { loadScanSequence.current++; setScanId(''); setScan(null); setFindings([]); setChanges(null); setArtifacts([]); setDetail(null); void loadScans() }, [loadScans])
  useEffect(() => { void loadScan() }, [loadScan])
  useEffect(() => {
    if (!token || !scanId) return
    const timer = window.setInterval(() => { void loadScan(); void loadScans() }, 7000)
    return () => window.clearInterval(timer)
  }, [token, scanId, loadScan, loadScans])
  useEffect(() => {
    if (!token || !projectId) { setSchedules([]); return }
    void api<Schedule[]>(`/projects/${projectId}/schedules`, token).then(setSchedules)
      .catch(err => setError((err as Error).message))
  }, [token, projectId, view])
  useEffect(() => {
    if (!detail) return
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') setDetail(null) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [detail])

  async function startScan(profile: string) {
    if (!projectId) return
    setBusy(true)
    try {
      const created = await api<Scan>(`/projects/${projectId}/scans`, token, { method: 'POST', body: JSON.stringify({ profile }) })
      loadScanSequence.current++; setScanId(created.id); setScan(null); setFindings([]); setChanges(null); setArtifacts([]); setDetail(null); setView('overview'); await loadScans(); setError('')
    } catch (err) { setError((err as Error).message) } finally { setBusy(false) }
  }

  async function download(path: string, name?: string, expectedScanId?: string) {
    try {
      const response = await fetch('/api' + path, { headers: { Authorization: `Bearer ${token}` } })
      if (!response.ok) throw new Error(`Download failed: ${response.status}`)
      if (expectedScanId && response.headers.get('X-Scan-ID') !== expectedScanId) throw new Error('Báo cáo không khớp lần quét đã chọn')
      const disposition = response.headers.get('Content-Disposition') || ''
      const filename = name || /filename="?([^";]+)"?/i.exec(disposition)?.[1] || 'download'
      const url = URL.createObjectURL(await response.blob())
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click()
      URL.revokeObjectURL(url)
    } catch (err) { setError((err as Error).message) }
  }

  if (!token) return <div className="login-screen"><div className="login-card">
    <div className="brand-mark">R<span>·</span></div>
    <div className="eyebrow">PUBLIC INTERNET ATTACK SURFACE</div>
    <h1>Recon Workbench</h1>
    <p>Đăng nhập bằng ADMIN_TOKEN cấu hình trên máy chủ. Token chỉ lưu trong phiên trình duyệt.</p>
    <form onSubmit={event => { event.preventDefault(); sessionStorage.setItem('recon-token', tokenDraft); setToken(tokenDraft) }}>
      <label>Access token<input type="password" value={tokenDraft} onChange={e => setTokenDraft(e.target.value)} minLength={20} required autoFocus /></label>
      <button className="primary" type="submit">Mở workspace <span>↗</span></button>
    </form>
  </div></div>

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">R<span>·</span></div><div><strong>RECON</strong><small>WORKBENCH</small></div></div>
      <div className="side-label">WORKSPACE</div>
      <button className={`side-link ${view === 'overview' ? 'active' : ''}`} onClick={() => setView('overview')}><span>◫</span> Tổng quan</button>
      <button className={`side-link ${view === 'assets' ? 'active' : ''}`} onClick={() => setView('assets')}><span>◎</span> Tài sản & endpoint</button>
      <button className={`side-link ${view === 'risks' ? 'active' : ''}`} onClick={() => setView('risks')}><span>◇</span> Rủi ro cần kiểm tra</button>
      <button className={`side-link ${view === 'report' ? 'active' : ''}`} onClick={() => setView('report')}><span>▤</span> Báo cáo</button>
      <button className={`side-link ${view === 'schedule' ? 'active' : ''}`} onClick={() => setView('schedule')}><span>◷</span> Lịch chạy</button>
      <div className="side-label projects-label">DỰ ÁN <button title="Thêm dự án" onClick={() => setShowNew(true)}>＋</button></div>
      <div className="project-list">{projects.map(p => <button key={p.id} className={`project-link ${p.id === projectId ? 'selected' : ''}`} onClick={() => { setProjectId(p.id); setView('overview') }}><span className="project-dot" /> <span><strong>{p.name}</strong><small>{p.root_domain}</small></span></button>)}</div>
      <div className="sidebar-bottom"><div className="pulse-dot" /> Public vantage point <button onClick={() => { sessionStorage.removeItem('recon-token'); setToken('') }}>Đăng xuất</button></div>
    </aside>
    <main className="main">
      <header className="topbar"><div className="breadcrumb">Workspace <span>/</span> {project?.name || 'Chưa có dự án'} <span>/</span> {view === 'overview' ? 'Tổng quan' : view === 'assets' ? 'Tài sản' : view === 'risks' ? 'Rủi ro' : view === 'report' ? 'Báo cáo' : 'Lịch chạy'}</div><div className="topbar-right"><span className="top-chip"><i /> INTERNET RECON</span><span>{date(new Date().toISOString())}</span></div></header>
      <div className="content">
        {error && <div className="alert"><span>{error}</span><button onClick={() => setError('')}>×</button></div>}
        {!project ? <div className="empty-start"><span className="big-icon">◎</span><h2>Chưa có mục tiêu</h2><p>Tạo dự án bug bounty đầu tiên cùng phạm vi được chương trình cho phép.</p><button className="primary" onClick={() => setShowNew(true)}>Tạo dự án</button></div> : <>
          <div className="page-head"><div><div className="eyebrow">PROJECT / {project.root_domain.toUpperCase()}</div><h1>{project.name}</h1><p>Phạm vi: {project.allow_domains.join(', ')}{project.deny_domains.length ? ` · Loại trừ: ${project.deny_domains.join(', ')}` : ''}</p></div><div className="head-actions"><button className="secondary" onClick={() => setShowEdit(true)}>⚙ Phạm vi</button><select aria-label="Chọn scan" value={scanId} onChange={e => { loadScanSequence.current++; setScanId(e.target.value); setScan(null); setFindings([]); setChanges(null); setArtifacts([]); setDetail(null) }}><option value="">Chọn lần quét</option>{scans.map(s => <option key={s.id} value={s.id}>{date(s.created_at)} · {s.profile} · {s.state}</option>)}</select><select aria-label="Profile quét" value={profile} onChange={e => setProfile(e.target.value)}><option value="passive">Passive</option><option value="standard">Standard</option><option value="deep">Deep</option></select><button className="primary" disabled={busy || !project.active} onClick={() => void startScan(profile)}>▶ Chạy quét</button></div></div>
          <div className="scope-strip"><span><b>DOMAIN</b>{project.root_domain}</span><span><b>HOST LIMIT</b>{project.policy.max_hosts.toLocaleString()}</span><span><b>URL LIMIT</b>{project.policy.max_urls.toLocaleString()}</span><span><b>ACTIVE SCAN</b>{project.policy.allow_port_scan || project.policy.allow_service_scan || project.policy.allow_path_scan || project.policy.allow_nuclei ? 'Theo policy' : 'Tắt'}</span></div>
          {view === 'overview' && <>
            <div className="section-title"><div><h2>Tổng quan lần quét</h2><p>Kết quả được giữ theo từng thời điểm để so sánh thay đổi.</p></div>{scan && <span className={`status ${scan.state}`}>{scan.state}</span>}</div>
            {!scan ? <div className="empty-panel">Chọn hoặc chạy một lần quét để xem dashboard.</div> : <>
              <div className="metrics">
                <Metric label="SUBDOMAIN" value={scan.subdomain_count ?? Math.max(0, (scan.counts?.domain || 0) - 1)} icon="◎" onClick={() => setDetail('domain')} />
                <Metric label="WEB ORIGIN" value={scan.counts?.['http.origin'] || 0} icon="▣" onClick={() => setDetail('http.origin')} />
                <Metric label="URL LỊCH SỬ" value={scan.counts?.historical_url || 0} icon="◷" onClick={() => setDetail('historical_url')} />
                <Metric label="URL CHƯA XÁC MINH" value={scan.counts?.['http.discovered_url'] || 0} icon="↗" onClick={() => setDetail('http.discovered_url')} />
                <Metric label="ENDPOINT CÓ PHẢN HỒI" value={scan.counts?.['http.endpoint'] || 0} icon="✓" onClick={() => setDetail('http.endpoint')} />
                <Metric label="CỔNG / DỊCH VỤ" value={scan.counts?.['network.port'] || scan.counts?.['network.service'] || 0} icon="⌘" subtitle={`${scan.counts?.['network.port'] || 0} cổng · ${scan.counts?.['network.service'] || 0} dịch vụ`} onClick={() => setDetail('network.port')} />
                <Metric label="TÍN HIỆU RỦI RO" value={scan.finding_count || 0} icon="◇" onClick={() => setDetail('risks')} />
              </div>
              {scan.profile === 'deep' && scan.coverage.nuclei && <section className="panel nuclei-overview">
                <div className="panel-head"><h3>Nuclei · tín hiệu cần xác minh</h3><small>{scan.coverage.nuclei.status.toUpperCase()}</small></div>
                <p>{scan.coverage.nuclei.detail || 'Xem độ phủ pipeline để biết trạng thái.'}</p>
                <div className="nuclei-severities">{(['critical', 'high', 'medium', 'low', 'info'] as const).map(level =>
                  <span key={level} className={`severity ${level}`}>{level}: {nucleiFindings.filter(x => x.severity === level).length}</span>)}</div>
                {nucleiFindings.slice(0, 5).map(item => <div className="nuclei-overview-row" key={item.id}>
                  <span className={`severity ${item.severity}`}>{item.severity}</span><strong>{item.title}</strong>
                  <code>{item.asset}</code><small>{String(item.evidence.template_id || '—')}</small>
                </div>)}
                {nucleiFindings.length > 0 && <button className="secondary" onClick={() => setView('risks')}>Xem {nucleiFindings.length} finding →</button>}
              </section>}
              {coverageGaps.length > 0 && <section className="coverage-alert"><div><strong>{coverageGaps.length} bước cần chú ý</strong><p>{scan.state === 'running' || scan.state === 'queued' ? 'Scan đang chạy; độ phủ sẽ được cập nhật sau từng bước.' : 'Độ phủ chưa đầy đủ. 0 finding không có nghĩa mục tiêu an toàn.'}</p></div><ul>{coverageGaps.map(([name, stage]) => <li key={name}><b>{name}</b><span>{stage.detail || stage.status}</span></li>)}</ul><button className="secondary" onClick={() => setShowEdit(true)}>Kiểm tra policy</button></section>}
              <div className="panel-grid"><section className="panel"><div className="panel-head"><h3>Độ phủ pipeline</h3><small>{scan.profile.toUpperCase()} PROFILE</small></div><div className="stage-list">{Object.keys(scan.coverage).length ? Object.entries(scan.coverage).map(([name, stage]) => <div className="stage" key={name}><span className={`stage-icon ${stage.status}`}>{stage.status === 'completed' ? '✓' : stage.status === 'running' ? '◌' : stage.status === 'failed' ? '!' : '–'}</span><span className="stage-name"><strong>{name}</strong><small>{stage.detail || stage.status}</small></span><span className="stage-count">{stage.count}</span></div>) : <p className="muted">Đang chờ worker khởi chạy.</p>}</div></section>
              <section className="panel"><div className="panel-head"><h3>Thay đổi từ lần trước</h3><small>{changes?.previous_scan_id ? 'DELTA' : 'BASELINE'}</small></div><div className="delta-stats"><div><strong>+{changes?.added.length || 0}</strong><span>Bản ghi mới</span></div><div><strong>−{changes?.removed.length || 0}</strong><span>Không thấy lại</span></div></div><div className="delta-list">{changes?.added.slice(0, 8).map(x => <div key={x.type + x.asset}><span>＋</span><code>{x.asset}</code></div>)}{!changes?.previous_scan_id && <p className="muted">Lần quét đầu tiên sẽ tạo dữ liệu gốc để so sánh.</p>}</div></section></div>
              <div className="section-title report-title"><div><h2>Báo cáo & dữ liệu</h2><p>Xem báo cáo trên web hoặc tải dữ liệu để xử lý tiếp.</p></div>{scan.state === 'running' && <button className="secondary" onClick={() => void api(`/scans/${scan.id}/cancel`, token, { method: 'POST' }).then(loadScan).catch(err => setError(err.message))}>Yêu cầu hủy</button>}</div>
              <div className="downloads"><button onClick={() => setView('report')}>▤ Xem báo cáo</button><button onClick={() => void download(`/scans/${scan.id}/report.md`, undefined, scan.id)}>↓ Markdown</button><button onClick={() => void download(`/scans/${scan.id}/report.pdf?download=true`, undefined, scan.id)}>↓ PDF</button><button onClick={() => void download(`/scans/${scan.id}/export?format=jsonl`, undefined, scan.id)}>↓ JSONL</button><button onClick={() => void download(`/scans/${scan.id}/export?format=csv`, undefined, scan.id)}>↓ CSV</button><button onClick={() => void download(`/scans/${scan.id}/export?format=txt`, undefined, scan.id)}>↓ Targets TXT</button></div>
              <details className="panel artifact-panel"><summary>Raw artifacts · {artifacts.length} files</summary><div className="artifact-list">{artifacts.map(file => <button key={file.name} onClick={() => void download(`/scans/${scan.id}/artifacts/${file.name}`, file.name)}><code>{file.name}</code><span>{Math.ceil(file.size / 1024)} KB ↓</span></button>)}{!artifacts.length && <p className="muted">Chưa có artifact.</p>}</div></details>
            </>}
          </>}
          {view === 'assets' && <><div className="section-title"><div><h2>Tài sản & endpoint</h2><p>Tìm kiếm và duyệt toàn bộ dữ liệu của lần quét theo từng trang.</p></div></div>
            {scan ? <ObservationBrowser key={`${scan.id}:${assetsKind}`} scanId={scan.id} token={token} initialKind={assetsKind}
              kinds={['all', ...Object.keys(scan.counts || {}).sort()]} refreshKey={JSON.stringify(scan.counts)}
              onDownload={selectedKind => void download(`/scans/${scan.id}/export?format=jsonl${selectedKind === 'all' ? '' : `&kind=${encodeURIComponent(selectedKind)}`}`, undefined, scan.id)} />
              : <div className="empty-panel">Chọn lần quét để xem tài sản.</div>}</>}
          {view === 'risks' && <><div className="section-title"><div><h2>Rủi ro cần xác minh</h2><p>Finding tự động là tín hiệu điều tra, cần xác nhận trước khi báo cáo cho chương trình.</p></div><span className="count-label">{findings.length} tín hiệu</span></div>
            <FindingBrowser findings={findings} coverageGaps={coverageGaps.length} /></>}
          {view === 'report' && (scan ? <ReportViewer key={scan.id} scanId={scan.id} token={token} counts={scan.counts || {}}
            onDownload={format => void download(`/scans/${scan.id}/report.${format}${format === 'pdf' ? '?download=true' : ''}`, undefined, scan.id)}
            onViewAll={kind => { setAssetsKind(kind); setView('assets') }} />
            : <div className="empty-panel">Chọn lần quét để xem báo cáo.</div>)}
          {view === 'schedule' && <><div className="section-title"><div><h2>Lịch chạy</h2><p>Worker chỉ tạo lần quét mới khi dự án không có job đang chạy.</p></div></div><ScheduleForm token={token} projectId={projectId} onCreated={() => void api<Schedule[]>(`/projects/${projectId}/schedules`, token).then(setSchedules)} /><div className="schedule-list">{schedules.map(item => <div className="schedule-row" key={item.id}><span className="schedule-glyph">◷</span><div><strong>{item.profile.toUpperCase()} · mỗi {item.interval_minutes >= 1440 ? `${item.interval_minutes / 1440} ngày` : `${item.interval_minutes / 60} giờ`}</strong><small>Lần tới: {date(item.next_run_at)}</small></div><span className="status completed">{item.enabled ? 'active' : 'paused'}</span><button className="text-button" onClick={() => void api(`/schedules/${item.id}`, token, { method: 'DELETE' }).then(() => setSchedules(current => current.filter(x => x.id !== item.id))).catch(err => setError(err.message))}>Xóa</button></div>)}{!schedules.length && <div className="empty-panel">Chưa đặt lịch cho dự án này.</div>}</div></>}
        </>}
      </div>
    </main>
    {detail && scan && <div className="drawer-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setDetail(null) }}>
      <aside className="detail-drawer" role="dialog" aria-modal="true" aria-label="Chi tiết ô tổng quan">
        <div className="drawer-head"><div><div className="eyebrow">LẦN QUÉT / {date(scan.created_at)}</div>
          <h2>{({ domain: 'Subdomain', 'http.origin': 'Web origin', historical_url: 'URL lịch sử',
            'http.discovered_url': 'URL Katana phát hiện, chưa xác minh', 'http.endpoint': 'Endpoint có phản hồi', 'network.port': 'Cổng và dịch vụ', risks: 'Tín hiệu rủi ro' } as Record<MetricKey, string>)[detail]}</h2>
          <p>Danh sách thuộc lần quét đang chọn. Bấm vào từng bản ghi để xem đầy đủ dữ liệu.</p></div>
          <button className="drawer-close" aria-label="Đóng chi tiết" onClick={() => setDetail(null)}>×</button></div>
        {detail === 'risks' ? <FindingBrowser findings={findings} coverageGaps={coverageGaps.length} />
          : <ObservationBrowser key={`${scan.id}:${detail}`} scanId={scan.id} token={token} initialKind={detail}
              kinds={detail === 'network.port' ? ['network.port', 'network.service'] : undefined}
              excludeAsset={detail === 'domain' ? project?.root_domain : undefined}
              refreshKey={JSON.stringify(scan.counts)} />}
        <div className="drawer-footer"><button className="secondary" onClick={() => { setAssetsKind(detail === 'risks' ? 'all' : detail); setView(detail === 'risks' ? 'risks' : 'assets'); setDetail(null) }}>Xem trên trang đầy đủ →</button></div>
      </aside>
    </div>}
    {showNew && <ProjectModal token={token} onClose={() => setShowNew(false)} onCreated={p => { setProjects(current => [p, ...current]); setProjectId(p.id); setShowNew(false) }} />}
    {showEdit && project && <ProjectModal token={token} initial={project} onClose={() => setShowEdit(false)} onCreated={p => { setProjects(current => current.map(x => x.id === p.id ? p : x)); setShowEdit(false) }} />}
  </div>
}

function Metric({ label, value, icon, subtitle, onClick }: { label: string; value: number; icon: string; subtitle?: string; onClick: () => void }) {
  return <button className="metric" onClick={onClick} aria-label={`${label}: ${value}. Xem chi tiết`}>
    <div className="metric-icon">{icon}</div><strong>{value.toLocaleString()}</strong><span>{label}</span>
    {subtitle && <small>{subtitle}</small>}<em>Chi tiết ↗</em>
  </button>
}

function ScheduleForm({ token, projectId, onCreated }: { token: string; projectId: string; onCreated: () => void }) {
  const [profile, setProfile] = useState('passive')
  const [interval, setIntervalValue] = useState(1440)
  const [error, setError] = useState('')
  return <form className="schedule-form" onSubmit={async e => { e.preventDefault(); try { await api(`/projects/${projectId}/schedules`, token, { method: 'POST', body: JSON.stringify({ profile, interval_minutes: interval }) }); setError(''); onCreated() } catch (err) { setError((err as Error).message) } }}><label>PROFILE<select value={profile} onChange={e => setProfile(e.target.value)}><option value="passive">Passive</option><option value="standard">Standard</option><option value="deep">Deep</option></select></label><label>CHU KỲ<select value={interval} onChange={e => setIntervalValue(Number(e.target.value))}><option value={360}>6 giờ</option><option value={1440}>Hằng ngày</option><option value={10080}>Hằng tuần</option></select></label><button className="primary" type="submit">＋ Tạo lịch</button>{error && <span className="form-error">{error}</span>}</form>
}

function ProjectModal({ token, initial, onClose, onCreated }: { token: string; initial?: Project; onClose: () => void; onCreated: (project: Project) => void }) {
  const [name, setName] = useState(initial?.name || '')
  const [root, setRoot] = useState(initial?.root_domain || '')
  const [allow, setAllow] = useState(initial?.allow_domains.join('\n') || '')
  const [deny, setDeny] = useState(initial?.deny_domains.join('\n') || '')
  const [ips, setIps] = useState(initial?.allow_ips.join('\n') || '')
  const [policy, setPolicy] = useState<Policy>(() => ({ ...defaultPolicy, ...initial?.policy,
    nuclei_mode: initial?.policy.nuclei_mode || (initial?.policy.nuclei_template_ids.length ? 'manual' : 'preset') }))
  const [active, setActive] = useState(initial?.active ?? true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: React.FormEvent) {
    event.preventDefault(); setBusy(true)
    try {
      const project = await api<Project>(initial ? `/projects/${initial.id}` : '/projects', token, { method: initial ? 'PUT' : 'POST', body: JSON.stringify({ name, root_domain: root, allow_domains: splitLines(allow || root), deny_domains: splitLines(deny), allow_ips: splitLines(ips), policy, active }) })
      onCreated(project)
    } catch (err) { setError((err as Error).message) } finally { setBusy(false) }
  }
  const needsPortScope = policy.allow_service_scan && (!policy.allow_port_scan || splitLines(ips).length === 0)
  const needsTemplates = policy.allow_nuclei && (policy.nuclei_mode === 'manual' && policy.nuclei_template_ids.length === 0 || policy.nuclei_mode === 'preset' && policy.nuclei_presets.length === 0)
  return <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) onClose() }}>
    <div className="modal">
      <div className="modal-header"><div><div className="eyebrow">{initial ? 'EDIT PROGRAM' : 'NEW PROGRAM'}</div><h2>{initial ? 'Chỉnh phạm vi dự án' : 'Tạo dự án bug bounty'}</h2></div><button onClick={onClose}>×</button></div>
      <form onSubmit={e => void submit(e)}>
        <div className="form-grid">
          <label>Tên dự án<input required value={name} onChange={e => setName(e.target.value)} placeholder="Acme public scope" /></label>
          <label>Root domain<input required value={root} onChange={e => setRoot(e.target.value)} placeholder="example.com" /></label>
          <label className="wide">Domain được phép <small>Mỗi dòng một mẫu. Dùng *.example.com chỉ khi wildcard nằm trong scope.</small><textarea value={allow} onChange={e => setAllow(e.target.value)} placeholder={'example.com\n*.example.com'} /></label>
          <label>Domain loại trừ<textarea value={deny} onChange={e => setDeny(e.target.value)} placeholder="internal.example.com" /></label>
          <label>IP/CIDR được phép quét cổng<textarea value={ips} onChange={e => setIps(e.target.value)} placeholder="8.8.8.8/32" /></label>
        </div>
        <div className="form-section">Giới hạn & quyền quét</div>
        <div className="policy-grid">
          <label>Host tối đa<input type="number" min="1" max="10000" value={policy.max_hosts} onChange={e => setPolicy({ ...policy, max_hosts: Number(e.target.value) })} /></label>
          <label>URL tối đa<input type="number" min="1" max="100000" value={policy.max_urls} onChange={e => setPolicy({ ...policy, max_urls: Number(e.target.value) })} /></label>
          <label>HTTP req/s<input type="number" min="1" max="100" value={policy.http_rate_per_second} onChange={e => setPolicy({ ...policy, http_rate_per_second: Number(e.target.value) })} /></label>
          <label>Katana: trang/domain<input type="number" min="1" max="5000" value={policy.katana_max_pages_per_domain} onChange={e => setPolicy({ ...policy, katana_max_pages_per_domain: Number(e.target.value) })} /></label>
          <label>Katana: phút crawl<input type="number" min="1" max="60" value={policy.katana_crawl_minutes} onChange={e => setPolicy({ ...policy, katana_crawl_minutes: Number(e.target.value) })} /></label>
          <label>Katana: KB/phản hồi<input type="number" min="64" max="10240" value={policy.katana_max_response_kb} onChange={e => setPolicy({ ...policy, katana_max_response_kb: Number(e.target.value) })} /></label>
        </div>
        <div className="toggle-row">
          <label><input type="checkbox" checked={policy.allow_port_scan} onChange={e => setPolicy({ ...policy, allow_port_scan: e.target.checked })} /> Quét cổng trên IP public đã khai báo</label>
          <label><input type="checkbox" checked={policy.allow_service_scan} onChange={e => setPolicy({ ...policy, allow_service_scan: e.target.checked })} /> Nmap service detection (Deep)</label>
          <label><input type="checkbox" checked={policy.allow_path_scan} onChange={e => setPolicy({ ...policy, allow_path_scan: e.target.checked })} /> Dirsearch (Deep)</label>
          <label><input type="checkbox" checked={policy.allow_nuclei} onChange={e => setPolicy({ ...policy, allow_nuclei: e.target.checked })} /> Nuclei (Deep)</label>
          <label><input type="checkbox" checked={active} onChange={e => setActive(e.target.checked)} /> Dự án hoạt động</label>
        </div>
        {policy.allow_nuclei && <NucleiConfig token={token} projectId={initial?.id} policy={policy} onChange={setPolicy} />}
        {(needsPortScope || needsTemplates) && <div className="policy-warning">
          <strong>Các bước Deep sẽ bị bỏ qua nếu thiếu điều kiện:</strong>
          {needsPortScope && <p>Nmap cần bật quét cổng và khai báo IP/CIDR public nằm trong scope. Không tự lấy IP DNS làm phạm vi quét cổng.</p>}
          {needsTemplates && <p>Nuclei cần chọn ít nhất một preset hoặc Template ID phù hợp với chế độ hiện tại.</p>}
        </div>}
        {error && <div className="form-error">{error}</div>}
        <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>Hủy</button><button type="submit" disabled={busy} className="primary">{initial ? 'Lưu thay đổi' : 'Tạo dự án'}</button></div>
      </form>
    </div>
  </div>
}

export default App
