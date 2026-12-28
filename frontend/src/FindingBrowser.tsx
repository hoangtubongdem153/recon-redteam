import { useMemo, useState } from 'react'

export type Finding = {
  id: string; asset: string; title: string; severity: string; confidence: string
  source: string; description: string; evidence: Record<string, unknown>
}

export default function FindingBrowser({ findings, coverageGaps }: { findings: Finding[]; coverageGaps: number }) {
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('all')
  const [page, setPage] = useState(0)
  const pageSize = 30
  const filtered = useMemo(() => findings.filter(item =>
    (severity === 'all' || item.severity === severity) &&
    (!search || `${item.asset} ${item.title} ${item.source} ${item.description} ${item.evidence.template_id || ''}`.toLowerCase().includes(search.toLowerCase()))
  ), [findings, search, severity])
  const pageItems = filtered.slice(page * pageSize, (page + 1) * pageSize)
  return <div className="finding-browser">
    <div className="filter-bar"><select aria-label="Mức độ rủi ro" value={severity} onChange={event => { setSeverity(event.target.value); setPage(0) }}>
      <option value="all">Tất cả mức độ</option>{[...new Set(findings.map(item => item.severity))].sort().map(value =>
        <option key={value} value={value}>{value}</option>)}
    </select><input aria-label="Tìm tín hiệu rủi ro" placeholder="Tìm tài sản, tiêu đề, nguồn..." value={search}
      onChange={event => { setSearch(event.target.value); setPage(0) }} /></div>
    <p className="result-count">{filtered.length.toLocaleString()} tín hiệu</p>
    {pageItems.length ? <div className="finding-list">{pageItems.map(item => <section className="finding" key={item.id}>
      <div><span className={`severity ${item.severity}`}>{item.severity}</span><span className="confidence">{item.confidence}</span></div>
      <h3>{item.title}</h3><code>{item.asset}</code>
      {item.source === 'nuclei' ? <div className="nuclei-finding-summary">
        <span>Template <code>{String(item.evidence.template_id || '—')}</code></span>
        <span>{String(item.evidence.evidence_summary || 'Template matched')}</span>
      </div> : <p>{item.description}</p>}
      <details><summary>Nguồn và bằng chứng</summary><small>Nguồn: {item.source}</small>
        <pre>{JSON.stringify(item.evidence, null, 2)}</pre></details>
    </section>)}</div> : <div className="empty-panel">
      {findings.length ? 'Không có tín hiệu phù hợp bộ lọc.' : `Chưa ghi nhận tín hiệu rủi ro. ${coverageGaps ? `Có ${coverageGaps} bước thiếu độ phủ.` : 'Kết quả này không chứng minh mục tiêu an toàn.'}`}
    </div>}
    {filtered.length > pageSize && <div className="pagination"><span>Trang {page + 1} / {Math.ceil(filtered.length / pageSize)}</span>
      <button disabled={page === 0} onClick={() => setPage(value => value - 1)}>← Trước</button>
      <button disabled={(page + 1) * pageSize >= filtered.length} onClick={() => setPage(value => value + 1)}>Sau →</button></div>}
  </div>
}
