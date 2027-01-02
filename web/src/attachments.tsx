import { useEffect, useRef, useState } from "preact/hooks";
import { api, formatBytes, formatDate, type APIError } from "./api";
import "./attachments.css";

export type AttachmentRecord = {
  id: string;
  document_id?: string;
  folder?: string;
  file_name: string;
  media_type: string;
  size_bytes: number;
  classification: string;
  created_at: string;
};

type Access = { token: string; onUnauthorized: () => void };
type Page = { items: AttachmentRecord[]; has_more: boolean };
const pageSize = 20;

export function AttachmentRow({ item, token, onUnauthorized }: Access & { item: AttachmentRecord }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function download() {
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError(false);
    try {
      const response = await fetch("/api/v1/attachments/" + encodeURIComponent(item.id), {
        headers: { Authorization: "Bearer " + token },
        cache: "no-store", signal: controller.signal, redirect: "error",
      });
      if (response.status === 401) return onUnauthorized();
      if (!response.ok) throw new Error();
      const blob = await response.blob();
      if (controller.signal.aborted) return;
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = item.file_name;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    } catch {
      if (!controller.signal.aborted) setError(true);
    } finally {
      setBusy(false);
    }
  }

  return <div class="document-row attachment-row">
    <div class="document-icon" aria-hidden="true">↓</div>
    <div class="document-main">
      <strong title={item.file_name}>{item.file_name}</strong>
      <span>{item.folder && item.folder + " · "}{formatBytes(item.size_bytes)} · {item.classification === "sensitive" ? "Sensível" : "Normal"} · {formatDate(item.created_at)}</span>
      {error && <small role="alert">Não foi possível baixar o arquivo.</small>}
    </div>
    <button class="button button-quiet" type="button" disabled={busy} aria-label={"Baixar " + item.file_name}
      onClick={() => void download()}>{busy ? "Baixando…" : "Baixar"}</button>
  </div>;
}

type Props = Access & { parent?: { id: string; classification: string }; refreshKey?: number };

export function Attachments({ token, onUnauthorized, parent, refreshKey }: Props) {
  const [page, setPage] = useState<Page | null>(null);
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [sensitive, setSensitive] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [message, setMessage] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const inherited = parent?.classification === "sensitive";

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(pageSize), offset: String(offset) });
    if (parent) params.set("document_id", parent.id);
    setPage(null);
    setFailed(false);
    api<Page>(token, "/api/v1/attachments?" + params, { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setPage(data); })
      .catch((error: APIError) => {
        if (controller.signal.aborted) return;
        if (error.status === 401) onUnauthorized();
        else setFailed(true);
      });
    return () => controller.abort();
  }, [token, parent?.id, offset, revision, refreshKey]);

  async function upload(event: Event) {
    event.preventDefault();
    if (!file || busy) return;
    if (file.size > 25 * 1024 * 1024) return setMessage("O arquivo excede o limite de 25 MiB.");
    const body = new FormData();
    body.append("file", file);
    if (parent) body.append("document_id", parent.id);
    body.append("classification", inherited || sensitive ? "sensitive" : "normal");
    setBusy(true);
    setMessage("");
    try {
      await api(token, "/api/v1/attachments", { method: "POST", body });
      setMessage("Arquivo enviado.");
      if (input.current) input.current.value = "";
      setFile(null);
      setOffset(0);
      setRevision(n => n + 1);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else setMessage("Não foi possível enviar o arquivo. Verifique o acesso e tente novamente.");
    } finally {
      setBusy(false);
    }
  }

  return <section class="panel attachments">
    <div class="panel-heading"><div>
      <span class="eyebrow">{parent ? "NESTE DOCUMENTO" : "BIBLIOTECA"}</span>
      <h2>{parent ? "Anexos" : "Todos os anexos"}</h2>
    </div></div>
    <form class="attachment-form" onSubmit={event => void upload(event)}>
      <input ref={input} type="file" aria-label="Selecionar arquivo" disabled={busy}
        onChange={event => { setFile(event.currentTarget.files?.[0] ?? null); setMessage(""); }} />
      <label><input type="checkbox" checked={inherited || sensitive} disabled={inherited || busy}
        onChange={event => setSensitive(event.currentTarget.checked)} /> Sensível</label>
      <button class="button button-primary" type="submit" disabled={!file || busy}>{busy ? "Enviando…" : "Enviar arquivo"}</button>
    </form>
    <p>Até 25 MiB por arquivo. {inherited ? "Este documento exige anexos sensíveis." : "Arquivos sensíveis são criptografados e ficam fora da pesquisa."}</p>
    {message && <p role="status">{message}</p>}
    {failed ? <button type="button" class="text-button" onClick={() => setRevision(n => n + 1)}>Falha ao listar. Tentar novamente</button>
      : !page ? <p role="status">Carregando anexos…</p>
      : page.items.length === 0 ? <p>Nenhum anexo disponível nesta página.</p>
      : page.items.map(item => <AttachmentRow key={item.id} item={item} token={token} onUnauthorized={onUnauthorized} />)}
    {(offset > 0 || page?.has_more) && <div class="attachment-pages">
      <button type="button" class="button button-quiet" disabled={!offset} onClick={() => setOffset(offset - pageSize)}>Anterior</button>
      <span>Página {offset / pageSize + 1}</span>
      <button type="button" class="button button-quiet" disabled={!page?.has_more} onClick={() => setOffset(offset + pageSize)}>Próxima</button>
    </div>}
  </section>;
}
