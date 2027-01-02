import { SkillsPage, PrivateSearch } from "./owner";
import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { api, formatDate, type APIError } from "./api";
import { Attachments, AttachmentRow, type AttachmentRecord } from "./attachments";
import { SystemPage } from "./system";

type Section = "skills" | "overview" | "attachments" | "documents" | "memories" | "tasks" | "history" | "search" | "audit" | "system";

type Health = {
  status: string;
  service: string;
  database: {
    status: string;
    schema_version: number;
    applied_migrations: number;
  };
  capture: {
    pending: number;
    retrying: number;
    failed: number;
    resolved: number;
    oldest_pending_at?: string;
    last_failure_at?: string;
  };
};

type DocumentRecord = {
  id: string;
  title: string;
  folder: string;
  content: string;
  classification: string;
  created_at: string;
  updated_at: string;
};

type TaskRecord = {
  id: string;
  title: string;
  details: string;
  status: string;
  due_at?: string;
  completed_at?: string;
  classification: string;
  created_at: string;
  updated_at: string;
};

type AuditEntry = {
  id: string;
  principal: string;
  action: string;
  resource_type?: string;
  resource_id?: string;
  decision: string;
  reason?: string;
  destination?: string;
  created_at: string;
  details?: Record<string, string>;
};

type MemoryReviewRecord = {
  id: string;
  type: string;
  topic?: string;
  content: string;
  classification: "normal" | "sensitive";
  agent_access: string;
  confidence?: number;
  created_at: string;
  updated_at: string;
};

type InteractionHistoryEvent = {
  id: string;
  event_type: string;
  actor: string;
  content: string;
  classification: "normal" | "sensitive";
  channel: string;
  created_at: string;
};

type InteractionHistoryPage = {
  events: InteractionHistoryEvent[];
  limit: number;
  offset: number;
  has_more: boolean;
};

type AuditPage = {
  entries: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
};

type SearchResult = {
  memories: Array<{ id: string; topic?: string; content: string }>;
  semantic_enabled: boolean;
  documents: DocumentRecord[];
  tasks: TaskRecord[];
  attachments: AttachmentRecord[];
};

const NAV_ITEMS: Array<{ id: Section; label: string; glyph: string }> = [
  { id: "overview", label: "Visão geral", glyph: "◫" },
  { id: "documents", label: "Documentos", glyph: "▤" },
  { id: "memories", label: "Memórias", glyph: "◈" },
  { id: "attachments", label: "Anexos", glyph: "⇩" },
  { id: "tasks", label: "Tarefas", glyph: "✓" },
  { id: "history", label: "Histórico", glyph: "◷" },
  { id: "search", label: "Pesquisa", glyph: "⌕" },
  { id: "audit", label: "Auditoria", glyph: "◎" },
  { id: "skills", label: "Skills", glyph: "◇" },
  { id: "system", label: "Sistema", glyph: "⚙" },
];

function decisionClass(decision: string): string {
  if (decision === "allow" || decision === "success") return "status status-good";
  if (decision === "deny" || decision === "failure") return "status status-bad";
  return "status status-warn";
}

function Login({
  onLogin,
  busy,
  error,
}: {
  onLogin: (token: string) => Promise<void>;
  busy: boolean;
  error: string;
}): JSX.Element {
  const [value, setValue] = useState("");

  return (
    <main class="login-screen">
      <div class="login-orbit" aria-hidden="true" />
      <section class="login-card">
        <div class="brand-lockup brand-lockup-login">
          <span class="brand-mark"><span /></span>
          <span class="brand-name">PicoPersonal</span>
        </div>
        <div class="eyebrow">AMBIENTE LOCAL</div>
        <h1>Seu espaço pessoal,<br />sob seu controle.</h1>
        <p class="login-copy">
          Informe o token local da API para abrir seu painel. Ele ficará somente
          na memória desta página e será descartado ao sair ou recarregar.
        </p>
        <form
          class="login-form"
          onSubmit={(event) => {
            event.preventDefault();
            void onLogin(value.trim());
          }}
        >
          <label for="api-token">Token de acesso</label>
          <input
            id="api-token"
            type="password"
            value={value}
            onInput={(event) => setValue(event.currentTarget.value)}
            placeholder="Cole o conteúdo de api.token"
            autoComplete="off"
            required
          />
          {error && <div class="form-error" role="alert">{error}</div>}
          <button class="button button-primary button-wide" type="submit" disabled={busy || !value.trim()}>
            {busy ? "Verificando..." : "Entrar no PicoPersonal"}
            <span aria-hidden="true">↗</span>
          </button>
        </form>
        <div class="login-footnote">
          <span class="secure-dot" /> Conexão autenticada com a API local
        </div>
      </section>
      <footer class="login-footer">PicoPersonal · memória privada, execução local</footer>
    </main>
  );
}

function App(): JSX.Element {
  const [token, setToken] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginError, setLoginError] = useState("");
  const [section, setSection] = useState<Section>("overview");
  const [health, setHealth] = useState<Health | null>(null);
  const [documents, setDocuments] = useState<DocumentRecord[]>([]);
  const [tasks, setTasks] = useState<TaskRecord[]>([]);
  const [audit, setAudit] = useState<AuditPage | null>(null);
  const [searchResults, setSearchResults] = useState<SearchResult | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchBusy, setSearchBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const logout = () => {
    setToken("");
    setHealth(null);
    setDocuments([]);
    setTasks([]);
    setAudit(null);
    setSearchResults(null);
    setSection("overview");
    setError("");
    setNotice("");
  };

  const login = async (candidate: string) => {
    if (!candidate) return;
    setLoginBusy(true);
    setLoginError("");
    try {
      await api<Health>(candidate, "/api/v1/health");
      setToken(candidate);
    } catch (cause) {
      setLoginError(cause instanceof Error ? cause.message : "Não foi possível autenticar.");
    } finally {
      setLoginBusy(false);
    }
  };

  useEffect(() => {
    if (!token) return;
    let active = true;
    setLoading(true);
    setError("");

    const load = async () => {
      try {
        const [status, docs, taskItems] = await Promise.all([
          api<Health>(token, "/api/v1/health"),
          api<DocumentRecord[]>(token, "/api/v1/documents?limit=50&offset=0"),
          api<TaskRecord[]>(token, "/api/v1/tasks?limit=50&offset=0"),
        ]);
        let auditPage: AuditPage = { entries: [], total: 0, limit: 8, offset: 0 };
        try {
          auditPage = await api<AuditPage>(token, "/api/v1/audit?limit=8&offset=0");
        } catch (auditCause) {
          if ((auditCause as APIError).status === 401) throw auditCause;
          setError(auditCause instanceof Error ? auditCause.message : "Auditoria indisponível.");
        }
        if (!active) return;
        setHealth(status);
        setDocuments(docs);
        setTasks(taskItems);
        setAudit(auditPage);
      } catch (cause) {
        if (!active) return;
        if ((cause as APIError).status === 401) {
          logout();
          return;
        }
        setError(cause instanceof Error ? cause.message : "Falha ao carregar os dados.");
      } finally {
        if (active) setLoading(false);
      }
    };

    void load();
    return () => { active = false; };
  }, [token, refreshKey]);

  const pendingTasks = tasks.filter((task) => task.status === "open" || task.status === "in_progress");
  const refresh = (clearNotice = true) => {
    if (clearNotice) setNotice("");
    setRefreshKey((current) => current + 1);
  };

  const createDocument = async (title: string, folder: string, content: string): Promise<boolean> => {
    setWorking(true);
    setError("");
    try {
      await api<DocumentRecord>(token, "/api/v1/documents", {
        method: "POST",
        body: JSON.stringify({ title, folder, content, classification: "normal" }),
      });
      setNotice("Documento criado.");
      refresh(false);
      return true;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Não foi possível criar o documento.");
      return false;
    } finally {
      setWorking(false);
    }
  };

  const createTask = async (title: string, details: string): Promise<boolean> => {
    setWorking(true);
    setError("");
    try {
      await api<TaskRecord>(token, "/api/v1/tasks", {
        method: "POST",
        body: JSON.stringify({ title, details, status: "open", classification: "normal" }),
      });
      setNotice("Tarefa criada.");
      refresh(false);
      return true;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Não foi possível criar a tarefa.");
      return false;
    } finally {
      setWorking(false);
    }
  };

  const completeTask = async (task: TaskRecord) => {
    setWorking(true);
    setError("");
    try {
      await api<TaskRecord>(token, `/api/v1/tasks/${encodeURIComponent(task.id)}`, {
        method: "PUT",
        body: JSON.stringify({
          title: task.title,
          details: task.details,
          status: "completed",
          due_at: task.due_at ?? null,
          classification: task.classification,
        }),
      });
      setNotice("Tarefa concluída.");
      refresh(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Não foi possível atualizar a tarefa.");
    } finally {
      setWorking(false);
    }
  };

  const runSearch = async (query: string) => {
    const normalized = query.trim();
    if (!normalized) {
      setSearchResults(null);
      return;
    }
    setSearchBusy(true);
    setError("");
    try {
      const result = await api<SearchResult>(
        token,
        `/api/v1/search?q=${encodeURIComponent(normalized)}`,
      );
      setSearchResults(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Falha na pesquisa.");
    } finally {
      setSearchBusy(false);
    }
  };

  const pageTitle = NAV_ITEMS.find((item) => item.id === section)?.label ?? "Visão geral";

  if (!token) {
    return <Login onLogin={login} busy={loginBusy} error={loginError} />;
  }

  return (
    <div class="app-shell">
      <aside class="sidebar">
        <div class="brand-lockup">
          <span class="brand-mark"><span /></span>
          <span class="brand-name">PicoPersonal</span>
        </div>
        <div class="sidebar-caption">ESPAÇO DE TRABALHO</div>
        <nav class="main-nav" aria-label="Navegação principal">
          {NAV_ITEMS.map((item) => (
            <button
              type="button"
              class={section === item.id ? "nav-item nav-item-active" : "nav-item"}
              onClick={() => { setSection(item.id); setError(""); setNotice(""); }}
              key={item.id}
            >
              <span class="nav-glyph" aria-hidden="true">{item.glyph}</span>
              <span>{item.label}</span>
              {item.id === "tasks" && pendingTasks.length > 0 && (
                <span class="nav-count">{pendingTasks.length}</span>
              )}
            </button>
          ))}
        </nav>
        <div class="sidebar-bottom">
          <div class="local-status">
            <span class={health?.status === "ok" ? "secure-dot" : "secure-dot secure-dot-muted"} />
            <div>
              <strong>{health?.status === "ok" ? "API conectada" : "Verificando API"}</strong>
              <small>Ambiente local</small>
            </div>
          </div>
          <button class="nav-item nav-logout" type="button" onClick={logout}>
            <span class="nav-glyph" aria-hidden="true">↪</span>
            <span>Sair da sessão</span>
          </button>
          <div class="sidebar-version">PicoPersonal · Console local</div>
        </div>
      </aside>

      <main class="main-area">
        <header class="topbar">
          <div class="breadcrumb">
            <span>Workspace</span><b>/</b><strong>{pageTitle}</strong>
          </div>
          <div class="topbar-actions">
            <span class="connection-label"><span class="secure-dot" /> Conectado</span>
            <button class="icon-button" type="button" title="Atualizar dados" onClick={() => refresh()}>↻</button>
            <button class="signout-button" type="button" onClick={logout}>Sair</button>
          <div class="avatar" title="Proprietário">P</div>
          </div>
        </header>

        <div class="content-wrap">
          <div class="page-heading">
            <div>
              <div class="eyebrow">PICO PERSONAL / CONSOLE</div>
              <h1>{pageTitle}</h1>
              <p class="page-subtitle">{sectionSubtitle(section)}</p>
            </div>
            <div class="heading-meta">
              <span class="live-pill"><span /> LOCAL FIRST</span>
              <span class="updated-label">{loading ? "Sincronizando..." : "Dados sincronizados"}</span>
            </div>
          </div>

          {error && <div class="notice notice-error" role="alert">{error}</div>}
          {notice && <div class="notice notice-success" role="status">{notice}</div>}

          {section === "overview" && (
            <Overview
              health={health}
              documents={documents}
              tasks={pendingTasks}
              audit={audit?.entries ?? []}
              loading={loading}
              onOpen={setSection}
              onComplete={completeTask}
              working={working}
            />
          )}
          {section === "documents" && (
            <DocumentsPage
              token={token}
              documents={documents}
              loading={loading}
              working={working}
              onCreate={createDocument}
              onError={setError}
              onUnauthorized={logout}
              onNotice={setNotice}
              onSaved={() => refresh(false)}
            />
          )}
          {section === "attachments" && <Attachments token={token} refreshKey={refreshKey} onUnauthorized={logout} />}
          {section === "tasks" && (
            <TasksPage
              tasks={tasks}
              loading={loading}
              working={working}
              onCreate={createTask}
              onComplete={completeTask}
            />
          )}
          {section === "search" && (
            <SearchPage token={token} onUnauthorized={logout}
              query={searchQuery}
              setQuery={setSearchQuery}
              results={searchResults}
              busy={searchBusy}
              onSearch={runSearch}
            />
          )}
          {section === "memories" && (
            <MemoryReviewPage
              token={token}
              onError={setError}
              onUnauthorized={logout}
              onNotice={setNotice}
            />
          )}
          {section === "history" && (
            <InteractionHistoryPage
              token={token}
              onError={setError}
              onUnauthorized={logout}
            />
          )}
          {section === "audit" && (
            <AuditPage token={token} onError={setError} onUnauthorized={logout} />
          )}
          {section === "skills" && <SkillsPage token={token} onUnauthorized={logout} />}
          {section === "system" && (
            <SystemPage token={token} refreshKey={refreshKey} onUnauthorized={logout}
              onSaved={() => setSearchResults(null)} />
          )}
          <footer class="content-footer">
            <span>PicoPersonal</span>
            <span>Seus dados permanecem no seu ambiente.</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function sectionSubtitle(section: Section): string {
  const subtitles: Record<Section, string> = {
    overview: "Uma visão clara do que está acontecendo no seu espaço pessoal.",
    attachments: "Envie arquivos avulsos ou abra um documento para vincular um anexo.",
    documents: "Notas e documentos armazenados localmente.",
    memories: "Revise candidatos antes de incorporá-los à memória confirmada.",
    tasks: "Acompanhe o trabalho pendente e registre novas tarefas.",
    history: "Consulte mensagens e eventos registrados nas interações.",
    search: "Encontre memórias, documentos, tarefas e anexos.",
    audit: "Acompanhe decisões de política e operações administrativas.",
    skills: "Gerencie as instruções locais do PicoClaw.",
    system: "Configure a pesquisa, confira o banco de dados e gerencie cópias locais.",
  };
  return subtitles[section];
}

function Overview({
  health,
  documents,
  tasks,
  audit,
  loading,
  onOpen,
  onComplete,
  working,
}: {
  health: Health | null;
  documents: DocumentRecord[];
  tasks: TaskRecord[];
  audit: AuditEntry[];
  loading: boolean;
  onOpen: (section: Section) => void;
  onComplete: (task: TaskRecord) => void;
  working: boolean;
}): JSX.Element {
  const recentTasks = tasks.slice(0, 4);
  return (
    <div class="dashboard-grid">
      <section class="metric-grid">
        <MetricCard label="Documentos" value={loading ? "—" : documents.length.toString()} caption="Notas armazenadas" glyph="▤" />
        <MetricCard label="Tarefas abertas" value={loading ? "—" : tasks.length.toString()} caption="Aguardando conclusão" glyph="✓" />
        <MetricCard label="Eventos recentes" value={loading ? "—" : audit.length.toString()} caption="Registros de auditoria" glyph="◎" />
      </section>

      <section class="metric-grid">
        <MetricCard
          label="Estado do sistema"
          value={health ? (health.status === "ok" ? "OK" : "Atenção") : "—"}
          caption={health ? "API e verificações locais" : "Aguardando verificação"}
          glyph="◎"
        />
        <MetricCard
          label="Banco SQLite"
          value={health?.database.status === "ok" ? `v${health.database.schema_version}` : "—"}
          caption={health ? `${health.database.applied_migrations} migrações aplicadas` : "Estado indisponível"}
          glyph="DB"
        />
        <MetricCard
          label="Fila de captura"
          value={health ? `${health.capture.pending} / ${health.capture.retrying} / ${health.capture.failed}` : "—"}
          caption="Pendentes / em retry / falhas finais"
          glyph="↻"
        />
      </section>

      <section class="panel panel-large">
        <div class="panel-heading">
          <div><span class="eyebrow">CONHECIMENTO</span><h2>Documentos recentes</h2></div>
          <button class="text-button" type="button" onClick={() => onOpen("documents")}>Ver todos <span>→</span></button>
        </div>
        {documents.length === 0 ? (
          <EmptyState title="Nenhum documento ainda" detail="Crie sua primeira nota para começar a organizar seu conhecimento." />
        ) : (
          <div class="document-list">
            {documents.slice(0, 5).map((document) => (
              <div class="document-row" key={document.id}>
                <div class="document-icon">MD</div>
                <div class="document-main">
                  <strong>{document.title}</strong>
                  <span>{document.folder || "Sem pasta"}</span>
                </div>
                <time>{formatDate(document.updated_at)}</time>
              </div>
            ))}
          </div>
        )}
      </section>

      <section class="panel panel-side">
        <div class="panel-heading">
          <div><span class="eyebrow">AÇÃO</span><h2>Próximas tarefas</h2></div>
          <button class="text-button" type="button" onClick={() => onOpen("tasks")}>Ver todas <span>→</span></button>
        </div>
        {recentTasks.length === 0 ? (
          <EmptyState title="Tudo em dia" detail="Nenhuma tarefa aberta no momento." />
        ) : (
          <div class="task-list">
            {recentTasks.map((task) => (
              <div class="task-row" key={task.id}>
                <button
                  class="task-check"
                  type="button"
                  aria-label={`Concluir ${task.title}`}
                  disabled={working}
                  onClick={() => onComplete(task)}
                />
                <div class="task-main">
                  <strong>{task.title}</strong>
                  <span>{task.due_at ? `Prazo ${formatDate(task.due_at)}` : "Sem prazo definido"}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section class="panel panel-full">
        <div class="panel-heading">
          <div><span class="eyebrow">GOVERNANÇA</span><h2>Atividade de auditoria</h2></div>
          <button class="text-button" type="button" onClick={() => onOpen("audit")}>Abrir auditoria <span>→</span></button>
        </div>
        <AuditTable entries={audit.slice(0, 5)} />
      </section>
    </div>
  );
}

function MetricCard({ label, value, caption, glyph }: { label: string; value: string; caption: string; glyph: string }): JSX.Element {
  return (
    <div class="metric-card">
      <div class="metric-top"><span>{label}</span><i>{glyph}</i></div>
      <strong>{value}</strong>
      <small>{caption}</small>
    </div>
  );
}

function DocumentsPage({
  token,
  documents,
  loading,
  working,
  onCreate,
  onError,
  onUnauthorized,
  onNotice,
  onSaved,
}: {
  token: string;
  documents: DocumentRecord[];
  loading: boolean;
  working: boolean;
  onCreate: (title: string, folder: string, content: string) => Promise<boolean>;
  onError: (value: string) => void;
  onUnauthorized: () => void;
  onNotice: (value: string) => void;
  onSaved: () => void;
}): JSX.Element {
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState("");
  const [folder, setFolder] = useState("inbox");
  const [content, setContent] = useState("");
  const [selectedDocument, setSelectedDocument] = useState<DocumentRecord | null>(null);
  const [editTitle, setEditTitle] = useState("");
  const [editFolder, setEditFolder] = useState("");
  const [editContent, setEditContent] = useState("");
  const [loadingDocument, setLoadingDocument] = useState(false);
  const [savingDocument, setSavingDocument] = useState(false);

  const submit = async (event: Event) => {
    event.preventDefault();
    if (!title.trim()) return;
    const saved = await onCreate(title.trim(), folder.trim(), content);
    if (!saved) return;
    setTitle("");
    setFolder("inbox");
    setContent("");
    setShowForm(false);
  };

  const openDocument = async (document: DocumentRecord) => {
    setLoadingDocument(true);
    onError("");
    try {
      const loaded = await api<DocumentRecord>(
        token,
        `/api/v1/documents/${encodeURIComponent(document.id)}`,
      );
      setSelectedDocument(loaded);
      setEditTitle(loaded.title);
      setEditFolder(loaded.folder);
      setEditContent(loaded.content);
      setShowForm(false);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Não foi possível abrir o documento.");
    } finally {
      setLoadingDocument(false);
    }
  };

  const hasUnsavedChanges = selectedDocument !== null && (
    editTitle !== selectedDocument.title ||
    editFolder !== selectedDocument.folder ||
    editContent !== selectedDocument.content
  );

  const closeEditor = () => {
    if (hasUnsavedChanges && !window.confirm("Descartar as alterações que ainda não foram salvas?")) {
      return;
    }
    setSelectedDocument(null);
    setEditTitle("");
    setEditFolder("");
    setEditContent("");
    onError("");
  };

  const saveDocument = async (event: Event) => {
    event.preventDefault();
    if (!selectedDocument || !editTitle.trim()) return;
    setSavingDocument(true);
    onError("");
    try {
      const updated = await api<DocumentRecord>(
        token,
        `/api/v1/documents/${encodeURIComponent(selectedDocument.id)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            title: editTitle.trim(),
            folder: editFolder.trim(),
            content: editContent,
            classification: selectedDocument.classification,
          }),
        },
      );
      setSelectedDocument(updated);
      setEditTitle(updated.title);
      setEditFolder(updated.folder);
      setEditContent(updated.content);
      onNotice("Documento salvo.");
      onSaved();
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Não foi possível salvar o documento.");
    } finally {
      setSavingDocument(false);
    }
  };

  if (selectedDocument) {
    return (
      <div class="page-stack">
        <section class="panel">
          <div class="panel-heading document-editor-heading">
            <div>
              <span class="eyebrow">EDITOR MARKDOWN · {selectedDocument.classification.toUpperCase()}</span>
              <h2>Editar documento</h2>
            </div>
            <button class="button button-quiet" type="button" onClick={closeEditor} disabled={savingDocument}>
              Voltar à lista
            </button>
          </div>
          <form class="create-form document-editor-form" onSubmit={(event) => void saveDocument(event)}>
            <div class="form-grid">
              <label>
                Título
                <input value={editTitle} onInput={(event) => setEditTitle(event.currentTarget.value)} required />
              </label>
              <label>
                Pasta
                <input value={editFolder} onInput={(event) => setEditFolder(event.currentTarget.value)} placeholder="inbox" />
              </label>
            </div>
            <label>
              Conteúdo Markdown
              <textarea
                class="document-editor-content"
                rows={18}
                value={editContent}
                onInput={(event) => setEditContent(event.currentTarget.value)}
                placeholder="Escreva seu documento em Markdown..."
              />
            </label>
            <div class="document-editor-footer">
              <span class="document-editor-state">
                {hasUnsavedChanges ? "Alterações não salvas" : `Última atualização: ${formatDate(selectedDocument.updated_at)}`}
              </span>
              <div class="form-actions">
                <button class="button button-quiet" type="button" onClick={closeEditor} disabled={savingDocument}>
                  Cancelar
                </button>
                <button class="button button-primary" type="submit" disabled={savingDocument || !editTitle.trim() || !hasUnsavedChanges}>
                  {savingDocument ? "Salvando..." : "Salvar alterações"}
                </button>
              </div>
            </div>
          </form>
        </section>
        <Attachments key={selectedDocument.id} parent={selectedDocument} token={token} onUnauthorized={onUnauthorized} />
      </div>
    );
  }

  return (
    <div class="page-stack">
      <section class="panel">
        <div class="panel-heading">
          <div><span class="eyebrow">BIBLIOTECA</span><h2>Seus documentos</h2></div>
          <button class="button button-primary" type="button" onClick={() => setShowForm((value) => !value)}>
            <span>＋</span> Novo documento
          </button>
        </div>
        {showForm && (
          <form class="create-form" onSubmit={(event) => void submit(event)}>
            <div class="form-grid">
              <label>Título<input value={title} onInput={(event) => setTitle(event.currentTarget.value)} required placeholder="Ex.: Ideias para o projeto" /></label>
              <label>Pasta<input value={folder} onInput={(event) => setFolder(event.currentTarget.value)} placeholder="inbox" /></label>
            </div>
            <label>Conteúdo Markdown<textarea rows={6} value={content} onInput={(event) => setContent(event.currentTarget.value)} placeholder="Comece a escrever..." /></label>
            <div class="form-actions">
              <button class="button button-quiet" type="button" onClick={() => setShowForm(false)}>Cancelar</button>
              <button class="button button-primary" type="submit" disabled={working || !title.trim()}>{working ? "Salvando..." : "Criar documento"}</button>
            </div>
          </form>
        )}
        {loading ? <LoadingState /> : documents.length === 0 ? (
          <EmptyState title="Sua biblioteca está vazia" detail="Crie um documento Markdown para começar." />
        ) : (
          <div class="document-list">
            {documents.map((document) => (
              <button
                class="document-row document-row-expanded document-row-button"
                type="button"
                key={document.id}
                onClick={() => void openDocument(document)}
                disabled={loadingDocument}
              >
                <div class="document-icon">MD</div>
                <div class="document-main">
                  <strong>{document.title}</strong>
                  <span>{document.folder || "Sem pasta"} · {document.classification}</span>
                </div>
                <time>{formatDate(document.updated_at)}</time>
                <span class="document-open-mark" aria-hidden="true">→</span>
              </button>
            ))}
          </div>
        )}
        {loadingDocument && <div class="loading-state"><span class="spinner" /> Abrindo documento...</div>}
      </section>
    </div>
  );
}

function TasksPage({
  tasks,
  loading,
  working,
  onCreate,
  onComplete,
}: {
  tasks: TaskRecord[];
  loading: boolean;
  working: boolean;
  onCreate: (title: string, details: string) => Promise<boolean>;
  onComplete: (task: TaskRecord) => void;
}): JSX.Element {
  const [title, setTitle] = useState("");
  const [details, setDetails] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [filter, setFilter] = useState("active");

  const visible = tasks.filter((task) => {
    if (filter === "completed") return task.status === "completed";
    if (filter === "all") return true;
    return task.status === "open" || task.status === "in_progress";
  });

  const submit = async (event: Event) => {
    event.preventDefault();
    if (!title.trim()) return;
    const saved = await onCreate(title.trim(), details.trim());
    if (!saved) return;
    setTitle("");
    setDetails("");
    setShowForm(false);
  };

  return (
    <div class="page-stack">
      <section class="panel">
        <div class="panel-heading">
          <div><span class="eyebrow">ORGANIZAÇÃO</span><h2>Lista de tarefas</h2></div>
          <button class="button button-primary" type="button" onClick={() => setShowForm((value) => !value)}>＋ Nova tarefa</button>
        </div>
        <div class="filter-tabs">
          {[
            ["active", "Em aberto"],
            ["completed", "Concluídas"],
            ["all", "Todas"],
          ].map(([id, label]) => (
            <button class={filter === id ? "filter-tab filter-tab-active" : "filter-tab"} type="button" onClick={() => setFilter(id)}>{label}</button>
          ))}
        </div>
        {showForm && (
          <form class="create-form" onSubmit={(event) => void submit(event)}>
            <label>Título<input value={title} onInput={(event) => setTitle(event.currentTarget.value)} required placeholder="Ex.: Revisar integração MCP" /></label>
            <label>Detalhes<textarea rows={3} value={details} onInput={(event) => setDetails(event.currentTarget.value)} placeholder="Contexto ou próximos passos..." /></label>
            <div class="form-actions">
              <button class="button button-quiet" type="button" onClick={() => setShowForm(false)}>Cancelar</button>
              <button class="button button-primary" type="submit" disabled={working || !title.trim()}>{working ? "Salvando..." : "Criar tarefa"}</button>
            </div>
          </form>
        )}
        {loading ? <LoadingState /> : visible.length === 0 ? (
          <EmptyState title="Nenhuma tarefa nesta lista" detail="Adicione uma tarefa para acompanhar uma próxima ação." />
        ) : (
          <div class="task-list task-list-panel">
            {visible.map((task) => (
              <div class="task-row task-row-large" key={task.id}>
                {task.status === "completed" ? (
                  <span class="task-complete-mark">✓</span>
                ) : (
                  <button class="task-check" type="button" disabled={working} onClick={() => onComplete(task)} aria-label={`Concluir ${task.title}`} />
                )}
                <div class="task-main">
                  <strong class={task.status === "completed" ? "task-done" : ""}>{task.title}</strong>
                  <span>{task.details || "Sem detalhes"} · Atualizada {formatDate(task.updated_at)}</span>
                </div>
                <span class={task.status === "completed" ? "status status-good" : "status status-neutral"}>{task.status === "in_progress" ? "Em andamento" : task.status === "completed" ? "Concluída" : task.status}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function SearchPage({
  token, onUnauthorized,
  query,
  setQuery,
  results,
  busy,
  onSearch,
}: {
  token: string;
  onUnauthorized: () => void;
  query: string;
  setQuery: (value: string) => void;
  results: SearchResult | null;
  busy: boolean;
  onSearch: (query: string) => Promise<void>;
}): JSX.Element {
  const [privateMode, setPrivateMode] = useState(false);
  const tabs = <div class="filter-tabs">
    <button class={privateMode ? "filter-tab" : "filter-tab filter-tab-active"} onClick={() => setPrivateMode(false)}>Pesquisa geral</button>
    <button class={privateMode ? "filter-tab filter-tab-active" : "filter-tab"} onClick={() => setPrivateMode(true)}>Pesquisa privada</button>
  </div>;
  if (privateMode) return <div class="page-stack">{tabs}<PrivateSearch token={token} onUnauthorized={onUnauthorized}/></div>;
  const total = results
    ? results.memories.length + results.documents.length + results.tasks.length + results.attachments.length
    : 0;
  return (
    <div class="page-stack">
      {tabs}
      <section class="search-hero">
        <div class="eyebrow">BUSCA LOCAL</div>
        <h2>O que você está procurando?</h2>
        <p>Pesquise em memórias confirmadas, documentos, tarefas e nomes de anexos. A busca é feita no seu servidor local.</p>
        <form class="search-form" onSubmit={(event) => { event.preventDefault(); void onSearch(query); }}>
          <span aria-hidden="true">⌕</span>
          <input value={query} onInput={(event) => setQuery(event.currentTarget.value)} placeholder="Digite palavras-chave..." autoComplete="off" />
          <button class="button button-primary" type="submit" disabled={busy || !query.trim()}>{busy ? "Buscando..." : "Pesquisar"}</button>
        </form>
      </section>
      {results && (
        <section class="panel">
          <div class="panel-heading">
            <div><span class="eyebrow">RESULTADOS</span><h2>{total} {total === 1 ? "correspondência" : "correspondências"}</h2></div>
            <span class="status status-neutral">{results.semantic_enabled ? "Busca híbrida em memórias" : "Busca por palavras"}</span>
          </div>
          {total === 0 ? <EmptyState title="Nenhum resultado encontrado" detail="Tente outros termos ou uma expressão mais simples." /> : (
            <div class="search-results">
              {results.memories.map((item) => (
                <ResultRow key={`memory-${item.id}`} glyph="◈" title={item.content} subtitle={item.topic ? `Memória · ${item.topic}` : "Memória confirmada"} />
              ))}
              {results.documents.map((item) => (
                <ResultRow key={item.id} glyph="MD" title={item.title} subtitle={`Documento · ${item.folder || "Sem pasta"}`} />
              ))}
              {results.tasks.map((item) => (
                <ResultRow key={item.id} glyph="✓" title={item.title} subtitle={`Tarefa · ${item.status}`} />
              ))}
              {results.attachments.map((item) => (
                <AttachmentRow key={item.id} item={item} token={token} onUnauthorized={onUnauthorized} />
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function ResultRow({ glyph, title, subtitle }: { glyph: string; title: string; subtitle: string }): JSX.Element {
  return (
    <div class="document-row">
      <div class="document-icon">{glyph}</div>
      <div class="document-main"><strong>{title}</strong><span>{subtitle}</span></div>
    </div>
  );
}

function MemoryReviewPage({
  token,
  onError,
  onUnauthorized,
  onNotice,
}: {
  token: string;
  onError: (value: string) => void;
  onUnauthorized: () => void;
  onNotice: (value: string) => void;
}): JSX.Element {
  const [records, setRecords] = useState<MemoryReviewRecord[]>([]);
  const [creating, setCreating] = useState(false);
  const [content, setContent] = useState("");
  const [topic, setTopic] = useState("");
  const [classification, setClassification] = useState("normal");
  const [busy, setBusy] = useState(true);
  const [workingId, setWorkingId] = useState("");

  const load = async () => {
    setBusy(true);
    onError("");
    try {
      const pending = await api<MemoryReviewRecord[]>(token, "/api/v1/memories/pending?limit=200");
      setRecords(pending);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Falha ao carregar memórias pendentes.");
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => { void load(); }, [token]);

  const addCandidate = async () => {
    setWorkingId("create");
    onError("");
    try {
      await api(token, "/api/v1/memories/pending", {
        method: "POST",
        body: JSON.stringify({ topic, content, classification }),
      });
      setContent("");
      setTopic("");
      setClassification("normal");
      setCreating(false);
      await load();
      onNotice("Memória enviada para revisão.");
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Não foi possível criar a memória.");
    } finally {
      setWorkingId("");
    }
  };

  const decide = async (record: MemoryReviewRecord, decision: "confirm" | "discard") => {
    setWorkingId(record.id);
    onError("");
    try {
      await api<void>(token, `/api/v1/memories/${encodeURIComponent(record.id)}/${decision}`, {
        method: "POST",
      });
      setRecords((current) => current.filter((item) => item.id !== record.id));
      onNotice(decision === "confirm" ? "Memória confirmada." : "Memória descartada.");
    } catch (cause) {
      const status = (cause as APIError).status;
      if (status === 401) {
        onUnauthorized();
      } else if (status === 409) {
        await load();
        onNotice("A memória já foi revisada. A fila foi atualizada.");
      } else {
        onError(cause instanceof Error ? cause.message : "Não foi possível atualizar a memória.");
      }
    } finally {
      setWorkingId("");
    }
  };

  return (
    <div class="page-stack">
      <section class="panel">
        <div class="panel-heading">
          <div>
            <span class="eyebrow">REVISÃO DO CONHECIMENTO</span>
            <h2>Candidatos pendentes</h2>
          </div>
          <div class="form-actions">
            <button class="button button-quiet" type="button" onClick={() => void load()} disabled={busy || !!workingId}>
              Atualizar
            </button>
            <button class="button button-primary" type="button" onClick={() => setCreating(!creating)} disabled={!!workingId} aria-expanded={creating}>
              {creating ? "Fechar" : "Nova memória"}
            </button>
          </div>
        </div>
        {creating && (
          <form class="create-form" onSubmit={(event) => { event.preventDefault(); void addCandidate(); }}>
            <div class="form-grid">
              <label>Assunto (opcional)
                <input value={topic} maxLength={128} disabled={!!workingId} onInput={(event) => setTopic(event.currentTarget.value)} />
              </label>
              <label>Classificação
                <select value={classification} disabled={!!workingId} onChange={(event) => setClassification(event.currentTarget.value)}>
                  <option value="normal">Normal</option>
                  <option value="sensitive">Sensível</option>
                </select>
              </label>
            </div>
            <label>Conteúdo
              <textarea rows={3} value={content} maxLength={4096} required disabled={!!workingId} onInput={(event) => setContent(event.currentTarget.value)} />
            </label>
            <small>{classification === "normal" ? "Após a confirmação, esta memória ficará disponível na busca e para o agente." : "A memória será criptografada e ficará fora da busca."} Não inclua senhas ou chaves de acesso.</small>
            <div class="form-actions">
              <button class="button button-primary" type="submit" disabled={busy || !!workingId || !content.trim()}>Enviar para revisão</button>
            </div>
          </form>
        )}
        <p class="memory-review-intro">
          Confirme apenas informações que devem permanecer disponíveis como conhecimento. Descartar preserva o registro de proveniência, mas impede que ele seja usado como memória confirmada.
        </p>
        {busy ? <LoadingState /> : records.length === 0 ? (
          <EmptyState title="Nenhuma memória pendente" detail="Novos candidatos aparecerão aqui para revisão." />
        ) : (
          <div class="memory-review-list">
            {records.map((record) => (
              <article class="memory-review-card" key={record.id}>
                <div class="memory-review-header">
                  <div>
                    <span class="eyebrow">{record.type.replaceAll("_", " ").toUpperCase()}</span>
                    {record.topic && <h3>{record.topic}</h3>}
                  </div>
                  <span class={record.classification === "sensitive" ? "status status-warn" : "status status-neutral"}>
                    {record.classification === "sensitive" ? "Sensível" : "Normal"}
                  </span>
                </div>
                <p class="memory-review-content">{record.content}</p>
                <div class="memory-review-meta">
                  <span>Recebida {formatDate(record.created_at)}</span>
                  {record.confidence !== undefined && <span>Confiança {Math.round(record.confidence * 100)}%</span>}
                  <span>{record.agent_access === "allow" ? "Disponível ao agente após confirmação" : "Acesso do agente restrito"}</span>
                </div>
                <div class="memory-review-actions">
                  <button
                    class="button button-quiet"
                    type="button"
                    disabled={!!workingId}
                    onClick={() => void decide(record, "discard")}
                  >
                    {workingId === record.id ? "Processando..." : "Descartar"}
                  </button>
                  <button
                    class="button button-primary"
                    type="button"
                    disabled={!!workingId}
                    onClick={() => void decide(record, "confirm")}
                  >
                    {workingId === record.id ? "Processando..." : "Confirmar memória"}
                  </button>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function InteractionHistoryPage({
  token,
  onError,
  onUnauthorized,
}: {
  token: string;
  onError: (value: string) => void;
  onUnauthorized: () => void;
}): JSX.Element {
  const pageSize = 50;
  const [events, setEvents] = useState<InteractionHistoryEvent[]>([]);
  const [nextOffset, setNextOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [busy, setBusy] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);

  const loadFirstPage = async () => {
    setBusy(true);
    setNextOffset(0);
    setHasMore(false);
    onError("");
    try {
      const page = await api<InteractionHistoryPage>(
        token,
        `/api/v1/history?limit=${pageSize}&offset=0`,
      );
      setEvents(page.events);
      setNextOffset(page.offset + page.limit);
      setHasMore(page.has_more);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Não foi possível carregar o histórico.");
    } finally {
      setBusy(false);
    }
  };

  const loadOlder = async () => {
    if (loadingMore || !hasMore) return;
    setLoadingMore(true);
    onError("");
    try {
      const page = await api<InteractionHistoryPage>(
        token,
        `/api/v1/history?limit=${pageSize}&offset=${nextOffset}`,
      );
      setEvents((current) => {
        const seen = new Set(current.map((event) => event.id));
        return [...current, ...page.events.filter((event) => !seen.has(event.id))];
      });
      setNextOffset(page.offset + page.limit);
      setHasMore(page.has_more);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Não foi possível carregar eventos anteriores.");
    } finally {
      setLoadingMore(false);
    }
  };

  useEffect(() => { void loadFirstPage(); }, [token]);

  return (
    <div class="page-stack">
      <section class="panel">
        <div class="panel-heading">
          <div>
            <span class="eyebrow">REGISTRO DE INTERAÇÕES</span>
            <h2>Linha do tempo</h2>
          </div>
          <button class="button button-quiet" type="button" onClick={() => void loadFirstPage()} disabled={busy || loadingMore}>
            Atualizar
          </button>
        </div>
        <p class="history-intro">
          Mensagens e resumos de eventos aparecem em ordem cronológica inversa. Chamadas e resultados de ferramentas são mostrados apenas como eventos, sem expor argumentos ou resultados completos.
        </p>
        {busy ? <LoadingState /> : (
          <>
            {events.length === 0 ? (
              <EmptyState
                title={hasMore ? "Nenhum evento visível nesta página" : "Nenhuma interação registrada"}
                detail={hasMore ? "Os registros desta página foram filtrados pelas regras de privacidade. Você ainda pode consultar páginas anteriores." : "As próximas interações capturadas aparecerão aqui."}
              />
            ) : (
              <div class="history-list">
                {events.map((event) => (
                  <article class="history-event" key={event.id}>
                    <div class="history-event-rail">
                      <span class={event.actor === "user" ? "history-event-dot history-event-user" : event.actor === "assistant" ? "history-event-dot history-event-assistant" : "history-event-dot"} />
                    </div>
                    <div class="history-event-body">
                      <div class="history-event-heading">
                        <div>
                          <strong>{historyEventLabel(event.event_type)}</strong>
                          <span>{event.actor === "user" ? "Usuário" : event.actor === "assistant" ? "Assistente" : event.actor === "tool" ? "Ferramenta" : "Sistema"} · {event.channel}</span>
                        </div>
                        <div class="history-event-meta">
                          {event.classification === "sensitive" && <span class="status status-warn">Sensível</span>}
                          <time>{formatDate(event.created_at)}</time>
                        </div>
                      </div>
                      {event.content && <p class="history-event-content">{event.content}</p>}
                    </div>
                  </article>
                ))}
              </div>
            )}
            {hasMore && (
              <div class="history-load-more">
                <button class="button button-quiet" type="button" onClick={() => void loadOlder()} disabled={loadingMore}>
                  {loadingMore ? "Carregando..." : "Carregar eventos anteriores"}
                </button>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}

function historyEventLabel(eventType: string): string {
  const labels: Record<string, string> = {
    user_message: "Mensagem recebida",
    assistant_message: "Resposta do assistente",
    tool_call: "Chamada de ferramenta",
    tool_result: "Evento de ferramenta",
    turn_started: "Turno iniciado",
    turn_finished: "Turno finalizado",
    runtime_event: "Evento de execução",
    system_event: "Evento do sistema",
  };
  return labels[eventType] ?? "Interação";
}

function AuditPage({ token, onError, onUnauthorized }: { token: string; onError: (value: string) => void; onUnauthorized: () => void }): JSX.Element {
  const [decision, setDecision] = useState("");
  const [action, setAction] = useState("");
  const [page, setPage] = useState<AuditPage | null>(null);
  const [busy, setBusy] = useState(true);

  const load = async () => {
    setBusy(true);
    onError("");
    const params = new URLSearchParams({ limit: "50", offset: "0" });
    if (decision) params.set("decision", decision);
    if (action) params.set("action", action);
    try {
      const result = await api<AuditPage>(token, `/api/v1/audit?${params.toString()}`);
      setPage(result);
    } catch (cause) {
      if ((cause as APIError).status === 401) onUnauthorized();
      else onError(cause instanceof Error ? cause.message : "Falha ao consultar auditoria.");
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => { void load(); }, [token, decision, action]);

  return (
    <div class="page-stack">
      <section class="panel">
        <div class="panel-heading">
          <div><span class="eyebrow">TRILHA DE SEGURANÇA</span><h2>Eventos registrados</h2></div>
          <span class="status status-neutral">{page?.total ?? "—"} eventos</span>
        </div>
        <div class="audit-filters">
          <label>Decisão
            <select value={decision} onChange={(event) => setDecision(event.currentTarget.value)}>
              <option value="">Todas</option>
              <option value="allow">Permitido</option>
              <option value="deny">Negado</option>
              <option value="approval">Aprovação</option>
              <option value="success">Sucesso</option>
              <option value="failure">Falha</option>
            </select>
          </label>
          <label>Ação
            <select value={action} onChange={(event) => setAction(event.currentTarget.value)}>
              <option value="">Todas</option>
              <option value="local_read">Leitura local</option>
              <option value="local_write">Escrita local</option>
              <option value="tool_execute">Execução de ferramenta</option>
              <option value="external_model_disclosure">Envio a modelo externo</option>
            </select>
          </label>
          <button class="button button-quiet" type="button" onClick={() => void load()} disabled={busy}>Atualizar</button>
        </div>
        {busy ? <LoadingState /> : <AuditTable entries={page?.entries ?? []} />}
      </section>
    </div>
  );
}

function AuditTable({ entries }: { entries: AuditEntry[] }): JSX.Element {
  if (entries.length === 0) {
    return <EmptyState title="Nenhum evento para exibir" detail="As decisões administrativas aparecerão aqui." />;
  }
  return (
    <div class="audit-list">
      {entries.map((entry) => (
        <div class="audit-row" key={entry.id}>
          <div class="audit-indicator" />
          <div class="audit-main">
            <strong>{entry.action.replaceAll("_", " ")}</strong>
            <span>{entry.principal} · {entry.resource_type || "recurso"}</span>
            {entry.reason && <small>{entry.reason}</small>}
          </div>
          <span class={decisionClass(entry.decision)}>{entry.decision}</span>
          <time>{formatDate(entry.created_at)}</time>
        </div>
      ))}
    </div>
  );
}

function EmptyState({ title, detail }: { title: string; detail: string }): JSX.Element {
  return (
    <div class="empty-state">
      <span class="empty-mark">◌</span>
      <strong>{title}</strong>
      <p>{detail}</p>
    </div>
  );
}

function LoadingState(): JSX.Element {
  return <div class="loading-state"><span class="spinner" /> Carregando dados locais...</div>;
}

export default App;
