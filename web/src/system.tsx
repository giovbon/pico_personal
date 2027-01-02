import { useEffect, useRef, useState } from "preact/hooks";
import { api, formatBytes, formatDate, type APIError } from "./api";
import "./system.css";

type Settings = { search_limit: number; hybrid_search: boolean };
type SystemInfo = {
  settings: Settings;
  schema_version: number;
  applied_migrations: number;
  database_bytes: number;
  models: Array<{ id: string; name: string; dimensions: number }>;
};
type Archive = { name: string; modified: string; bytes: number };
type Preview = {
  ticket: string;
  operation: "create" | "restore";
  archive?: string;
  target: string;
  expires_at: string;
  checksum?: string;
};
type Report = { name: string; schema_version: number; attachments: number; payload_bytes: number };
type Props = { token: string; refreshKey: number; onUnauthorized: () => void; onSaved: () => void };

function reportText(result: Report) {
  return `Esquema v${result.schema_version} · ${result.attachments} ${result.attachments === 1 ? "anexo" : "anexos"} · ${formatBytes(result.payload_bytes)} sem compressão`;
}

export function SystemPage({ token, refreshKey, onUnauthorized, onSaved }: Props) {
  const [info, setInfo] = useState<SystemInfo>();
  const [draft, setDraft] = useState<Settings>();
  const [archives, setArchives] = useState<Archive[]>();
  const [preview, setPreview] = useState<Preview>();
  const confirmation = useRef<HTMLElement>(null);
  useEffect(() => {
    if (preview) {
      confirmation.current?.focus({ preventScroll: true });
      confirmation.current?.scrollIntoView({ block: "nearest" });
    }
  }, [preview]);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [result, setResult] = useState("");
  const [integrity, setIntegrity] = useState<boolean>();
  const [verified, setVerified] = useState<Record<string, boolean>>({});

  function failure(cause: unknown, fallback: string) {
    const status = (cause as APIError).status;
    if (status === 401) { onUnauthorized(); return; }
    const messages: Record<number, string> = {
      403: "A política de acesso bloqueou esta operação.",
      409: "Operação indisponível. Aguarde a conclusão de outras operações e confira as permissões.",
      410: "A confirmação expirou ou já foi usada. Inicie a operação novamente.",
      422: "Não foi possível validar a cópia. Confira o arquivo no servidor antes de tentar novamente.",
      429: "Há muitas confirmações pendentes. Aguarde dois minutos.",
    };
    setError((status && messages[status]) || fallback);
  }

  useEffect(() => {
    let active = true;
    setError("");
    setVerified({});
    setIntegrity(undefined);
    void api<SystemInfo>(token, "/api/v1/system").then((data) => {
      if (active) { setInfo(data); setDraft(data.settings); }
    }).catch((cause) => { if (active) failure(cause, "Não foi possível ler as configurações."); });
    void api<Archive[]>(token, "/api/v1/backups").then((items) => {
      if (active) setArchives(items);
    }).catch((cause) => { if (active) failure(cause, "Não foi possível acessar a pasta privada de backups."); });
    return () => { active = false; };
  }, [token, refreshKey]);

  async function run(action: string, work: () => Promise<void>) {
    if (busy) return;
    setBusy(action);
    setError("");
    setNotice("");
    setResult("");
    try { await work(); }
    catch (cause) { failure(cause, "Operação não concluída. Atualize a página e confira o armazenamento local."); }
    finally { setBusy(""); }
  }

  function save() {
    if (!info || !draft) return;
    const current = info;
    void run("Salvando preferências…", async () => {
      const settings = await api<Settings>(token, "/api/v1/system/settings", {
        method: "PUT", body: JSON.stringify(draft),
      });
      setInfo({ ...current, settings });
      setDraft(settings);
      onSaved();
      setNotice("Preferências salvas. A próxima pesquisa usará os novos valores.");
    });
  }

  function check() {
    setIntegrity(undefined);
    void run("Verificando o banco…", async () => {
      const data = await api<{ ok: boolean }>(token, "/api/v1/system/check", { method: "POST" });
      setIntegrity(data.ok);
    });
  }

  function verify(name: string) {
    setVerified((old) => { const next = { ...old }; delete next[name]; return next; });
    void run("Verificando o arquivo e os anexos…", async () => {
      try {
        const data = await api<Report>(token, `/api/v1/backups/${encodeURIComponent(name)}/verify`, { method: "POST" });
        setVerified((old) => ({ ...old, [name]: true }));
        setResult(`Integridade confirmada. ${reportText(data)}`);
      } catch (cause) {
        if ((cause as APIError).status === 422) setVerified((old) => ({ ...old, [name]: false }));
        throw cause;
      }
    });
  }

  function prepare(archive?: string) {
    void run("Preparando confirmação…", async () => {
      const pending = await api<Preview>(token, "/api/v1/backups/preview", {
        method: "POST", body: JSON.stringify({ operation: archive ? "restore" : "create", archive }),
      });
      setPreview(pending);
    });
  }

  function decide(pending: Preview, approve: boolean) {
    const create = pending.operation === "create";
    void run(!approve ? "Cancelando…" : create ? "Criando e verificando a cópia…" : "Validando e restaurando a cópia…", async () => {
      setPreview(undefined);
      const data = await api<Report>(token, "/api/v1/backups/confirm", {
        method: "POST", body: JSON.stringify({ ticket: pending.ticket, approve }),
      });
      if (!approve) return;
      if (create) {
        setVerified((old) => ({ ...old, [data.name]: true }));
        setResult(`Backup criado e verificado. ${reportText(data)}`);
        setArchives(await api<Archive[]>(token, "/api/v1/backups"));
      } else {
        setResult(`Cópia restaurada na pasta ${data.name}. O banco ativo continua em uso. ${reportText(data)}`);
      }
    });
  }

  const locked = !!busy || !!preview;
  const changed = info && draft && (info.settings.search_limit !== draft.search_limit || info.settings.hybrid_search !== draft.hybrid_search);

  return (
    <div class="page-stack system-page">
      {error && <div role="alert" class="notice notice-error">{error}</div>}
      {notice && <div role="status" class="notice notice-success">{notice}</div>}
      {info && draft && (
        <div class="system-grid">
          <form class="panel system-card" onSubmit={(event) => { event.preventDefault(); save(); }}>
            <div class="panel-heading">
              <div><span class="eyebrow">PREFERÊNCIAS</span><h2>Pesquisa no painel</h2></div>
            </div>
            <label class="system-row">
              <span>Resultados por categoria<small>De 1 a 100 por pesquisa</small></span>
              <input type="number" min="1" max="100" required value={draft.search_limit || ""} disabled={locked}
                onInput={(event) => setDraft({ ...draft, search_limit: event.currentTarget.valueAsNumber || 0 })} />
            </label>
            <label class="system-row">
              <span>Busca semântica em memórias
                {info.models.map((model) => <small key={model.id}>{model.name} · {model.dimensions} dimensões</small>)}
                {!info.models.length && <small>Sem modelo local, a busca usa palavras.</small>}
              </span>
              <input type="checkbox" role="switch" checked={draft.hybrid_search} disabled={locked}
                onChange={(event) => setDraft({ ...draft, hybrid_search: event.currentTarget.checked })} />
            </label>
            <div class="system-actions">
              <button class="button button-primary" disabled={locked || !changed}>Salvar preferências</button>
              {changed && <button type="button" class="button button-quiet" disabled={locked} onClick={() => setDraft(info.settings)}>Desfazer</button>}
            </div>
          </form>
          <section class="panel system-card">
            <div class="panel-heading">
              <div><span class="eyebrow">ARMAZENAMENTO</span><h2>Banco de dados</h2></div>
              <span class="status status-neutral">SQLite</span>
            </div>
            <div class="system-row"><span>Tamanho lógico<small>Exclui anexos e arquivos de transação</small></span><strong>{formatBytes(info.database_bytes)}</strong></div>
            <div class="system-row"><span>Versão do esquema<small>{info.applied_migrations} migrações aplicadas</small></span><strong>v{info.schema_version}</strong></div>
            <div class="system-actions">
              <button class="button button-quiet" onClick={check} disabled={locked}>Verificar integridade</button>
              {integrity !== undefined && <span role="status" class={integrity ? "status status-good" : "status status-bad"}>{integrity ? "Banco íntegro" : "Falha de integridade"}</span>}
            </div>
          </section>
        </div>
      )}
      <section class="panel system-backups">
        <div class="panel-heading">
          <div><span class="eyebrow">RECUPERAÇÃO</span><h2>Backups locais</h2></div>
          <button class="button button-primary" disabled={locked || !archives} onClick={() => prepare()}>Criar backup</button>
        </div>
        <p>As cópias ficam no servidor, na pasta com o nome do banco seguido de <code>.backups</code>. Guarde a chave mestra separadamente.</p>
        {busy && <div class="backup-progress" role="status">{busy}</div>}
        {result && <div class="notice notice-success" role="status">{result}</div>}
        {preview && (
          <section ref={confirmation} tabIndex={-1} class="backup-preview" role="region" aria-label="Confirmação de backup">
            <h3>{preview.operation === "create" ? "Criar uma cópia do sistema?" : "Restaurar em uma nova pasta?"}</h3>
            <p>{preview.operation === "create"
              ? "O ZIP inclui o banco completo e os anexos. Dados normais permanecem legíveis. A chave mestra fica fora do arquivo."
              : "A restauração verifica o arquivo e cria uma cópia isolada. O banco atual não será substituído."}</p>
            {preview.archive && <p>Origem <code>{preview.archive}</code></p>}
            <p>Destino <code>{preview.target}</code></p>
            <small>Confirme até {new Date(preview.expires_at).toLocaleTimeString("pt-BR")}.</small>
            <div class="system-actions">
              <button class="button button-quiet" onClick={() => decide(preview, false)}>Cancelar</button>
              <button class="button button-primary" onClick={() => decide(preview, true)}>{preview.operation === "create" ? "Confirmar criação" : "Confirmar restauração"}</button>
            </div>
          </section>
        )}
        {!archives && !error && <p>Carregando backups…</p>}
        {archives?.length === 0 && !preview && !busy && (
          <div class="backup-empty"><strong>Nenhum backup local</strong><small>Crie uma cópia para verificar ou restaurar seus dados.</small></div>
        )}
        {archives?.map((item) => (
          <div class="backup-item" key={item.name}>
            <div class="document-icon">ZIP</div>
            <div class="backup-details">
              <strong>{formatDate(item.modified)} · {formatBytes(item.bytes)}</strong>
              <small>{item.name}</small>
            </div>
            {verified[item.name] !== undefined && <span class={verified[item.name] ? "status status-good" : "status status-bad"}>{verified[item.name] ? "Verificado" : "Inválido"}</span>}
            <div class="backup-actions">
              <button class="button button-quiet" disabled={locked} onClick={() => verify(item.name)}>Verificar</button>
              <button class="button button-quiet" disabled={locked || verified[item.name] === false} onClick={() => prepare(item.name)}>Restaurar</button>
            </div>
          </div>
        ))}
      </section>
    </div>
  );
}
