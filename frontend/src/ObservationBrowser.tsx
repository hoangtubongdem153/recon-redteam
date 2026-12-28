import { useEffect, useState } from 'react'

export type Observation = {
  type: string; asset: string; source: string; observed_at: string
  discovered_from?: string; evidence_ref?: string; data: Record<string, unknown>
  related_dns?: Record<string, unknown> | null; live_probe?: Record<string, unknown> | null
}

type Page = { items: Observation[]; total: number; limit: number; offset: number }

const labels: Record<string, string> = {
  domain: 'Domain / subdomain', 'http.origin': 'Web origin', historical_url: 'URL lịch sử',
  'http.discovered_url': 'URL chưa xác minh', 'http.endpoint': 'Endpoint có phản hồi', 'network.port': 'Cổng', 'network.service': 'Dịch vụ',
  'dns.record': 'DNS',
}

function detailSummary(item: Observation) {
  const data = item.data || {}
  if (item.type === 'domain') {
    const dns = item.related_dns
    return dns ? `DNS: ${[dns.addresses, dns.cname].flat().filter(Boolean).join(', ') || 'không có IP public'}` : 'Chưa có bản ghi DNS'
  }
  if (item.type === 'http.origin') {
    return [`HTTP ${data.status_code ?? '—'}`, data.title, data.webserver, data.ip,
      data.cdn ? 'CDN' : null].filter(Boolean).join(' · ')
  }
  if (item.type === 'http.endpoint') return `HTTP ${data.status_code ?? '—'} · ${item.source}`
  if (item.type === 'http.discovered_url') return 'Katana tìm thấy URL; chưa xác nhận phản hồi HTTP'
  if (item.type === 'historical_url') return [item.live_probe ? `Live HTTP ${item.live_probe.status_code ?? '—'}` : 'Chưa xác minh live',
    data.archive_timestamp, data.archive_status,
    Array.isArray(data.providers) ? data.providers.join(', ') : null].filter(Boolean).join(' · ')
  if (item.type === 'network.port' || item.type === 'network.service') {
    return [data.protocol, data.name || data.service, data.product, data.version].filter(Boolean).join(' · ')
  }
  if (item.type === 'dns.record') return [data.addresses, data.cname].flat().filter(Boolean).join(', ')
  return item.source
}

export default function ObservationBrowser({ scanId, token, initialKind = 'all', kinds, excludeAsset,
  refreshKey, onDownload }: {
  scanId: string; token: string; initialKind?: string; kinds?: string[]; excludeAsset?: string
  refreshKey?: string; onDownload?: (kind: string) => void
}) {
  const [kind, setKind] = useState(initialKind)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const [result, setResult] = useState<Page>({ items: [], total: 0, limit: 50, offset: 0 })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const pageSize = 50

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      setLoading(true)
      const params = new URLSearchParams({ limit: String(pageSize), offset: String(page * pageSize) })
      if (kind !== 'all') params.set('kind', kind)
      if (search.trim()) params.set('search', search.trim())
      if (excludeAsset && kind === 'domain') params.set('exclude_asset', excludeAsset)
      try {
        const response = await fetch(`/api/scans/${scanId}/observations/page?${params}`, {
          headers: { Authorization: `Bearer ${token}` }, signal: controller.signal,
        })
        if (!response.ok) throw new Error(`Không tải được danh sách (${response.status})`)
        const data = await response.json() as Page
        setResult(data)
        setError('')
      } catch (err) {
        if (!controller.signal.aborted) setError((err as Error).message)
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    }, search ? 300 : 0)
    return () => { window.clearTimeout(timer); controller.abort() }
  }, [scanId, token, kind, search, page, excludeAsset, refreshKey])

  const start = result.total ? page * pageSize + 1 : 0
  const end = Math.min((page + 1) * pageSize, result.total)
  return <div className="observation-browser">
    <div className="filter-bar">
      {kinds && <select aria-label="Loại dữ liệu" value={kind} onChange={event => { setKind(event.target.value); setPage(0) }}>
        {kinds.map(value => <option key={value} value={value}>{value === 'all' ? 'Tất cả loại' : labels[value] || value}</option>)}
      </select>}
      <input aria-label="Tìm tài sản hoặc nguồn" placeholder="Tìm host, URL, nguồn..." value={search}
        onChange={event => { setSearch(event.target.value); setPage(0) }} />
      {onDownload && <button onClick={() => onDownload(kind)}>↓ JSONL</button>}
    </div>
    {error && <div className="alert">{error}</div>}
    <div className="result-count">{loading ? 'Đang tải...' : `${start}–${end} / ${result.total.toLocaleString()} bản ghi`}</div>
    <div className="table-wrap"><table><thead><tr><th>LOẠI</th><th>TÀI SẢN</th><th>NGUỒN / THỜI ĐIỂM</th><th>CHI TIẾT</th></tr></thead>
      <tbody>{result.items.map((item, index) => <tr key={`${item.type}:${item.asset}:${index}`}>
        <td><span className="kind-badge">{labels[item.type] || item.type}</span></td>
        <td className="asset-cell">{item.asset}</td>
        <td>{item.source}<br /><small>{new Date(item.observed_at).toLocaleString('vi-VN')}</small></td>
        <td><span className="observation-summary">{detailSummary(item) || '—'}</span>
          <details><summary>Toàn bộ dữ liệu</summary><pre>{JSON.stringify({ data: item.data, related_dns: item.related_dns,
            live_probe: item.live_probe, discovered_from: item.discovered_from,
            evidence_ref: item.evidence_ref }, null, 2)}</pre></details></td>
      </tr>)}</tbody></table>
      {!loading && !result.items.length && <div className="empty-panel">Không có bản ghi phù hợp trong lần quét này.</div>}
    </div>
    <div className="pagination"><span>Trang {page + 1} / {Math.max(1, Math.ceil(result.total / pageSize))}</span>
      <button disabled={page === 0 || loading} onClick={() => setPage(value => value - 1)}>← Trước</button>
      <button disabled={end >= result.total || loading} onClick={() => setPage(value => value + 1)}>Sau →</button></div>
  </div>
}
