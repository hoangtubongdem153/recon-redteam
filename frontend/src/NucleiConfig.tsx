import { useEffect, useState } from 'react'
import type { Policy } from './App'

type Template = { id: string; name: string; severity: string; tags: string[]; protocols: string[] }
type Preview = {
  catalog_version: string | null; catalog_size: number; target_count: number
  template_count: number | null; template_count_estimate: number | null
  excluded: Record<string, number>; missing_ids: string[]; estimated_load: string
  by_preset: Record<string, number>
  templates: Template[]; note: string
}
const groups = [
  ['technology', 'Nhận diện công nghệ'], ['exposure', 'Lộ thông tin'],
  ['misconfiguration', 'Sai cấu hình Web'], ['vulnerability', 'CVE / lỗ hổng Web'],
  ['tls_dns', 'TLS / DNS'],
] as const
const capabilities = [
  ['headless', 'Headless'], ['oast', 'OAST'], ['code', 'Code templates'], ['dast', 'DAST / Fuzzing'],
] as const

function ids(value: string) { return [...new Set(value.split(/[\s,]+/).map(x => x.trim()).filter(Boolean))] }

export default function NucleiConfig({ token, projectId, policy, onChange }: {
  token: string; projectId?: string; policy: Policy; onChange: (policy: Policy) => void
}) {
  const [draft, setDraft] = useState(policy.nuclei_template_ids.join(', '))
  const [preview, setPreview] = useState<Preview | null>(null)
  const [error, setError] = useState('')
  const [showTemplates, setShowTemplates] = useState(false)
  const [offset, setOffset] = useState(0)
  const invalid = policy.nuclei_mode === 'preset' && !policy.nuclei_presets.length ||
    policy.nuclei_mode === 'manual' && !policy.nuclei_template_ids.length

  useEffect(() => {
    if (invalid) { setPreview(null); return }
    const abort = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const query = new URLSearchParams({ offset: String(offset), limit: '50' })
        if (projectId) query.set('project_id', projectId)
        const response = await fetch(`/api/nuclei/preview?${query}`, {
          method: 'POST', signal: abort.signal,
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(policy),
        })
        if (!response.ok) throw new Error(`Preview không khả dụng (${response.status})`)
        setPreview(await response.json() as Preview); setError('')
      } catch (err) { if (!abort.signal.aborted) setError((err as Error).message) }
    }, 350)
    return () => { window.clearTimeout(timer); abort.abort() }
  }, [token, projectId, policy, offset, invalid])

  const mode = (value: Policy['nuclei_mode']) => { setOffset(0); onChange({ ...policy, nuclei_mode: value }) }
  return <section className="nuclei-config" aria-label="Cấu hình Nuclei">
    <div className="nuclei-heading"><strong>Nuclei Scan · Deep</strong><small>Chọn cách Nuclei lấy template cho lần quét.</small></div>
    <div className="nuclei-modes" role="radiogroup" aria-label="Chế độ Nuclei">
      {([['preset', 'Preset'], ['default', 'Nuclei Default'], ['manual', 'Manual Template ID']] as const).map(([value, label]) =>
        <label key={value}><input type="radio" name="nuclei-mode" checked={policy.nuclei_mode === value} onChange={() => mode(value)} />{label}</label>)}
    </div>
    {policy.nuclei_mode === 'preset' && <details className="nuclei-presets" open>
      <summary>Nhóm tác vụ · {policy.nuclei_presets.length} đã chọn</summary>
      <div className="nuclei-options">{groups.map(([id, label]) => <label key={id}>
        <input type="checkbox" checked={policy.nuclei_presets.includes(id)} onChange={event => {
          setOffset(0)
          onChange({ ...policy, nuclei_presets: event.target.checked ? [...policy.nuclei_presets, id] : policy.nuclei_presets.filter(x => x !== id) })
        }} />{label}{preview?.by_preset[id] !== undefined && <small>({preview.by_preset[id].toLocaleString()})</small>}</label>)}</div>
    </details>}
    {policy.nuclei_mode === 'default' && <p className="nuclei-help">Nuclei tự chọn bộ template HTTP mặc định trên các web origin trong scope. Worker không truyền Template ID; Nuclei vẫn áp dụng bộ loại trừ và giới hạn tốc độ của dự án.</p>}
    {policy.nuclei_mode === 'manual' && <label className="nuclei-manual">Template ID, cách nhau bằng dấu phẩy hoặc dòng
      <textarea value={draft} onChange={event => { setDraft(event.target.value); setOffset(0); onChange({ ...policy, nuclei_template_ids: ids(event.target.value) }) }} placeholder="template-id-1, template-id-2" />
    </label>}
    <details className="nuclei-advanced"><summary>Advanced · bật theo nhu cầu</summary>
      <div className="nuclei-options">{capabilities.map(([key, label]) => <label key={key}>
        <input type="checkbox" checked={policy.nuclei_advanced[key]} onChange={event => { setOffset(0); onChange({ ...policy, nuclei_advanced: { ...policy.nuclei_advanced, [key]: event.target.checked } }) }} />{label}</label>)}</div>
      <small>Headless dùng trình duyệt trong worker; OAST cho phép callback; Code và DAST có thể tạo thêm lưu lượng.</small>
    </details>
    <label className="nuclei-timeout">Giới hạn thời gian Nuclei (phút)
      <input type="number" min="5" max="480" value={policy.nuclei_timeout_minutes}
        onChange={event => onChange({ ...policy, nuclei_timeout_minutes: Number(event.target.value) })} />
      <small>Khi hết thời gian, finding đã thu được vẫn được giữ và độ phủ sẽ ghi là chưa đầy đủ.</small>
    </label>
    <div className="nuclei-preview">
      <strong>Preview</strong>
      {invalid ? <p>Chọn ít nhất một nhóm hoặc nhập Template ID để xem trước.</p> : error ? <p className="form-error">{error}</p> : !preview ? <p>Đang đọc catalog template…</p> : <>
        <div className="nuclei-preview-grid">
          <span>Web origin lần quét gần nhất<b>{projectId ? preview.target_count : 'Chưa có dữ liệu'}</b></span>
          <span>Template {policy.nuclei_mode === 'default' ? 'ước tính' : 'khớp'}<b>{(preview.template_count ?? preview.template_count_estimate ?? 0).toLocaleString()}</b></span>
          <span>Loại trừ / trùng<b>{Object.values(preview.excluded).reduce((a, b) => a + b, 0).toLocaleString()}</b></span>
          <span>Tải ước tính<b>{preview.estimated_load.toUpperCase()}</b></span>
        </div>
        {!preview.catalog_version && <p className="form-error">Chưa có catalog Nuclei trong container. Hãy kiểm tra volume nuclei_templates và worker.</p>}
        {preview.catalog_version && <small>Catalog version: {preview.catalog_version} · {preview.catalog_size.toLocaleString()} template đã đọc.</small>}
        {preview.missing_ids.length > 0 && <p className="form-error">ID chưa cài: {preview.missing_ids.join(', ')}</p>}
        <small>{preview.note} Số target thực tế sẽ được xác định lại ở lần Deep Scan tới.</small>
        <button type="button" className="secondary" onClick={() => setShowTemplates(!showTemplates)}>{showTemplates ? 'Ẩn templates' : 'Xem templates'} →</button>
        {showTemplates && <div className="nuclei-template-list">
          {preview.templates.map(item => <div key={item.id}><code>{item.id}</code><span>{item.name}</span><small>{item.severity} · {item.protocols.join(', ')}</small></div>)}
          {!preview.templates.length && <p>Không có template trong trang này.</p>}
          <div className="nuclei-pager"><button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>← Trước</button><span>{offset + 1}–{offset + preview.templates.length}</span><button type="button" disabled={preview.templates.length < 50} onClick={() => setOffset(offset + 50)}>Sau →</button></div>
        </div>}
      </>}
    </div>
  </section>
}
