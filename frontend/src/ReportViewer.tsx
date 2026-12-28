import { useEffect, useState } from 'react'
import ReactMarkdown from 'react-markdown'

export default function ReportViewer({ scanId, token, counts, onDownload, onViewAll }: {
  scanId: string; token: string
  counts: Record<string, number>
  onDownload: (format: 'md' | 'pdf') => void; onViewAll: (kind: string) => void
}) {
  const [format, setFormat] = useState<'md' | 'pdf'>('md')
  const [raw, setRaw] = useState(false)
  const [markdown, setMarkdown] = useState('')
  const [pdfUrl, setPdfUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    const controller = new AbortController()
    if (format === 'md' && markdown) return () => { active = false; controller.abort() }
    if (format === 'pdf' && pdfUrl) return () => { active = false; controller.abort() }
    setLoading(true)
    void (async () => {
      try {
        const response = await fetch(`/api/scans/${scanId}/report.${format}`, {
          headers: { Authorization: `Bearer ${token}` }, signal: controller.signal,
        })
        if (!response.ok) throw new Error(`Không tải được báo cáo (${response.status})`)
        if (response.headers.get('X-Scan-ID') !== scanId) throw new Error('Báo cáo không khớp lần quét đã chọn')
        if (format === 'md') {
          const body = await response.text()
          if (active) setMarkdown(body)
        } else {
          const url = URL.createObjectURL(await response.blob())
          if (active) setPdfUrl(url)
          else URL.revokeObjectURL(url)
        }
        if (active) setError('')
      } catch (err) {
        if (active && !controller.signal.aborted) setError((err as Error).message)
      } finally {
        if (active) setLoading(false)
      }
    })()
    return () => { active = false; controller.abort() }
  }, [scanId, token, format, markdown, pdfUrl])

  useEffect(() => () => { if (pdfUrl) URL.revokeObjectURL(pdfUrl) }, [pdfUrl])

  return <section className="report-viewer">
    <div className="section-title"><div><h2>Báo cáo lần quét</h2><p>Scan ID: {scanId}</p></div>
      <button className="secondary" onClick={() => onViewAll('all')}>Xem toàn bộ bản ghi →</button></div>
    <div className="report-toolbar">
      <div className="report-tabs" role="tablist" aria-label="Định dạng báo cáo">
        <button role="tab" aria-selected={format === 'md'} className={format === 'md' ? 'selected' : ''}
          onClick={() => setFormat('md')}>Markdown</button>
        <button role="tab" aria-selected={format === 'pdf'} className={format === 'pdf' ? 'selected' : ''}
          onClick={() => setFormat('pdf')}>PDF</button>
      </div>
      <div className="report-actions">
        {format === 'md' && <button className="secondary" onClick={() => setRaw(value => !value)}>{raw ? 'Xem định dạng' : 'Xem mã Markdown'}</button>}
        <button className="secondary" onClick={() => onDownload(format)}>↓ Tải {format.toUpperCase()}</button>
      </div>
    </div>
    <p className="table-note">Báo cáo trình bày tối đa 100 tài sản mỗi loại. Danh sách có phân trang và bản xuất JSONL/CSV chứa đầy đủ bản ghi.</p>
    <div className="report-kind-links">{Object.entries(counts).filter(([, count]) => count > 0).map(([kind, count]) =>
      <button key={kind} onClick={() => onViewAll(kind)}>{kind} · {count.toLocaleString()} →</button>)}</div>
    {loading && <div className="empty-panel">Đang tạo báo cáo...</div>}
    {error && <div className="alert">{error}</div>}
    {!loading && !error && format === 'md' && <div className="report-content">
      {raw ? <pre className="markdown-source">{markdown}</pre> : <div className="markdown-rendered">
        <ReactMarkdown skipHtml components={{
          a: ({ href, children }) => href && /^https?:\/\//i.test(href)
            ? <a href={href} target="_blank" rel="noopener noreferrer">{children}</a> : <span>{children}</span>,
          img: ({ alt }) => <span>[Hình ảnh: {alt || 'đã ẩn'}]</span>,
        }}>{markdown}</ReactMarkdown>
      </div>}
    </div>}
    {!loading && !error && format === 'pdf' && pdfUrl && <div className="pdf-preview">
      <object data={pdfUrl} type="application/pdf" aria-label="Xem trước báo cáo PDF">
        Trình duyệt không hỗ trợ xem PDF tại đây. Dùng nút Tải PDF để mở báo cáo.
      </object>
    </div>}
  </section>
}
