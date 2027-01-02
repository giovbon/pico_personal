import { useEffect, useRef, useState } from "preact/hooks";
import { api, type APIError } from "./api";

type Props = { token: string; onUnauthorized: () => void };
type Skill = { name: string; enabled: boolean; revision: string; content: string };
const blank: Skill = { name: "", enabled: false, revision: "", content: "" };
const endpoint = "/api/v1/skills";

export function SkillsPage({token, onUnauthorized}: Props) {
  const [list, setList] = useState<Skill[]>([]);
  const [draft, setDraft] = useState<Skill | null>(null);
  const [original, setOriginal] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function execute(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try { await fn(); }
    catch (e) {
      const status = (e as APIError).status;
      if (status === 401) return onUnauthorized();
      setError(status === 503 ? "Configure PICO_PERSONAL_SKILLS_DIR no servidor para abrir as skills."
        : status === 409 ? "A skill mudou ou já existe. Volte à lista e abra novamente."
        : status === 400 ? "Confira o nome, a descrição e as instruções do SKILL.md. Não inclua credenciais."
        : "Não foi possível acessar esta skill.");
    } finally { setBusy(false); }
  }

  async function refresh() { setList(await api<Skill[]>(token, endpoint)); }
  useEffect(() => { void execute(refresh); }, [token]);

  function edit(item: Skill) {
    setDraft(item);
    setOriginal(item.content);
  }
  function save(item: Skill) {
    void execute(async () => {
      const saved = await api<Skill>(token, endpoint + "/" + encodeURIComponent(item.name), {
        method: "PUT", body: JSON.stringify(item),
      });
      edit(saved);
      setNotice(saved.enabled ? "Skill salva e ativa." : "Skill salva e desativada.");
    });
  }

  const dirty = draft && draft.content !== original;
  return <section class="panel">
    <div class="panel-heading">
      <div><span class="eyebrow">PICOCLAW</span><h2>{draft ? draft.name || "Nova skill" : "Skills do workspace"}</h2></div>
      {draft ? <button type="button" class="button button-quiet" disabled={busy} onClick={() => {
        if (dirty && !confirm("Descartar as alterações?")) return;
        setDraft(null);
        void execute(refresh);
      }}>Voltar</button> :
      <button type="button" class="button button-primary" disabled={busy || !!error} onClick={() => {
        setNotice(""); edit({...blank});
      }}>＋ Nova skill</button>}
    </div>
    {error && <p role="alert" class="notice notice-error">{error}</p>}
    {notice && <p role="status" class="notice notice-success">{notice}</p>}
    {draft ? <form class="create-form" onSubmit={e => {e.preventDefault(); save(draft);}}>
      {!draft.revision && <label>Nome da pasta
        <input required maxLength={64} placeholder="resumo-diario" value={draft.name} disabled={busy}
          pattern="[A-Za-z0-9]+(-[A-Za-z0-9]+)*" onInput={e => {
            const name = e.currentTarget.value;
            const header = "---\nname: " + name + "\ndescription: ";
            setDraft({...draft, name, content: !draft.content ? header + "\n---\n\n" :
              draft.content.replace(/^---\nname: .*\n/, "---\nname: " + name + "\n")});
          }}/></label>}
      <label>SKILL.md
        <textarea required rows={16} spellcheck={false} value={draft.content} disabled={busy}
          onInput={e => setDraft({...draft,content:e.currentTarget.value})}/></label>
      <span class="page-subtitle">Inclua name e description no cabeçalho YAML e escreva as instruções abaixo. Novas skills começam desativadas.</span>
      <div class="form-actions">
        {draft.revision && <button class="button button-quiet" type="button" disabled={busy || !!dirty}
          onClick={() => save({...draft,enabled:!draft.enabled})}>{draft.enabled ? "Desativar" : "Ativar"}</button>}
        <button class="button button-primary" disabled={busy || !dirty}>Salvar</button>
      </div>
    </form> : <>
      {!busy && !error && !list.length && <p class="page-subtitle">Nenhuma skill encontrada nesta pasta.</p>}
      {list.map(item => <button key={item.name} class="document-row document-row-button" disabled={busy}
        onClick={() => void execute(async () => edit(await api<Skill>(token, endpoint + "/" + item.name)))}>
        <div class="document-main"><strong>{item.name}</strong><span>{item.enabled ? "Ativa" : "Desativada"}</span></div>Editar
      </button>)}
    </>}
  </section>;
}

type Hit = {kind: string; text: string};
type Page = {items: Hit[]; has_more: boolean; offset: number};
const labels: Record<string,string> = {document:"Documento", task:"Tarefa", attachment:"Anexo", memory:"Memória", interaction_event:"Histórico"};

export function PrivateSearch({token,onUnauthorized}: Props) {
  const [term,setTerm] = useState("");
  const [hits,setHits] = useState<Hit[]>([]);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState(false);
  const [offset,setOffset] = useState<number | null>(0);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  function clear(value = "") {
    request.current?.abort(); setTerm(value); setOffset(0); setHits([]); setBusy(false); setError(false);
  }
  async function search(start: number) {
    const c = new AbortController();
    request.current = c;
    setBusy(true); setError(false);
    if (!start) setHits([]);
    try {
      let cursor = start;
      for (let i=0; i<10; i++) {
        const page = await api<Page>(token, "/api/v1/search/private", {method:"POST", signal:c.signal,
          body:JSON.stringify({query:term.trim(),offset:cursor})});
        if (c.signal.aborted) return;
        setHits(prev => [...prev,...page.items]);
        cursor = page.offset;
        setOffset(page.has_more ? cursor : null);
        if (!page.has_more || page.items.length) break;
      }
    } catch (e) {
      if (c.signal.aborted) return;
      if ((e as APIError).status === 401) return onUnauthorized();
      setError(true);
    } finally { if (!c.signal.aborted) setBusy(false); }
  }
  return <div class="page-stack">
    <section class="search-hero">
      <span class="eyebrow">ACESSO DO PROPRIETÁRIO</span><h2>Pesquisa privada</h2>
      <p>Busca literal nos registros sensíveis de documentos, tarefas, memórias, histórico e nomes de anexos. Segredos ficam excluídos.</p>
      <form class="search-form" onSubmit={e => {e.preventDefault(); if (!busy) void search(0);}}>
        <input aria-label="Termo privado" autoComplete="off" spellcheck={false} value={term}
          onInput={e=>clear(e.currentTarget.value)} placeholder="Texto a localizar..." />
        <button class="button button-primary" disabled={busy || !term.trim() || new TextEncoder().encode(term).length>256}>{busy?"Buscando…":"Pesquisar"}</button>
      </form>
    </section>
    {error && <p role="alert" class="notice notice-error">Não foi possível concluir a busca privada.</p>}
    {(busy || offset !== 0 || hits.length>0) && <section class="panel">
      <div class="panel-heading"><h2>{hits.length} resultado(s){offset!==null?" até agora":""}</h2>
        <button class="button button-quiet" onClick={()=>clear()}>Limpar</button></div>
      <div class="search-results">{hits.map(hit=><div class="document-row"><div class="document-main">
        <strong>{hit.text}</strong><span>{labels[hit.kind]}</span></div></div>)}</div>
      {offset!==null && !busy && <button class="button button-quiet" onClick={()=>void search(offset)}>Continuar busca</button>}
    </section>}
  </div>;
}
