package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const (
	maxJSONBodyBytes = 2 << 20
	maxAttachmentBytes = 25 << 20
)

type Server struct {
	skills         skillDirectory
	backups backupOperations
	model embedding.Encoder
	indexRequested chan struct{}
	db *storage.DB
	keyring *security.Keyring
	attachments *storage.AttachmentStore
	policy *policy.Engine
	token []byte
}

type documentRequest struct {
	Title string `json:"title"`
	Folder string `json:"folder"`
	Content string `json:"content"`
	Classification string `json:"classification"`
}

type taskRequest struct {
	Title string `json:"title"`
	Details string `json:"details"`
	Status string `json:"status"`
	DueAt *time.Time `json:"due_at"`
	Classification string `json:"classification"`
}

type dailyLogEntryRequest struct {
	ID string `json:"id"`
	Content string `json:"content"`
	Classification string `json:"classification"`
}

type documentResponse struct {
	ID string `json:"id"`
	Title string `json:"title"`
	Folder string `json:"folder"`
	Content string `json:"content"`
	Classification string `json:"classification"`
	AgentAccess string `json:"agent_access"`
	ContentHash string `json:"content_hash,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type taskResponse struct {
	ID string `json:"id"`
	Title string `json:"title"`
	Details string `json:"details"`
	Status string `json:"status"`
	DueAt *time.Time `json:"due_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Classification string `json:"classification"`
	AgentAccess string `json:"agent_access"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type attachmentResponse struct {
	Folder string `json:"folder,omitempty"`
	ID string `json:"id"`
	DocumentID string `json:"document_id,omitempty"`
	FileName string `json:"file_name"`
	MediaType string `json:"media_type"`
	SizeBytes int64 `json:"size_bytes"`
	SHA256 string `json:"sha256"`
	Classification string `json:"classification"`
	CreatedAt time.Time `json:"created_at"`
	DownloadURL string `json:"download_url,omitempty"`
}

type memorySearchResult struct {
	ID string `json:"id"`
	Topic string `json:"topic,omitempty"`
	Content string `json:"content"`
}

type searchResponse struct {
	Memories []memorySearchResult `json:"memories"`
	SemanticEnabled bool `json:"semantic_enabled"`
	Documents []documentResponse `json:"documents"`
	Tasks []taskResponse `json:"tasks"`
	Attachments []attachmentResponse `json:"attachments"`
}

type auditResponse struct {
	ID string `json:"id"`
	Principal string `json:"principal"`
	Action string `json:"action"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	Decision string `json:"decision"`
	Reason string `json:"reason,omitempty"`
	Destination string `json:"destination,omitempty"`
	OperationDigest string `json:"operation_digest,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Details map[string]string `json:"details,omitempty"`
}

type auditPageResponse struct {
	Entries []auditResponse `json:"entries"`
	Total int `json:"total"`
	Limit int `json:"limit"`
	Offset int `json:"offset"`
}

type historyEventResponse struct {
	ID string `json:"id"`
	EventType string `json:"event_type"`
	Actor string `json:"actor"`
	Content string `json:"content"`
	Classification string `json:"classification"`
	Channel string `json:"channel"`
	CreatedAt time.Time `json:"created_at"`
}

type historyPageResponse struct {
	Events []historyEventResponse `json:"events"`
	Limit int `json:"limit"`
	Offset int `json:"offset"`
	HasMore bool `json:"has_more"`
}

type memoryReviewResponse struct {
	ID string `json:"id"`
	Type string `json:"type"`
	Topic string `json:"topic,omitempty"`
	Content string `json:"content"`
	Classification string `json:"classification"`
	AgentAccess string `json:"agent_access"`
	Confidence *float64 `json:"confidence,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type healthDatabaseResponse struct {
	Status string `json:"status"`
	SchemaVersion int `json:"schema_version"`
	AppliedMigrations int `json:"applied_migrations"`
}

type captureHealthResponse struct {
	Pending int `json:"pending"`
	Retrying int `json:"retrying"`
	Failed int `json:"failed"`
	Resolved int `json:"resolved"`
	OldestPendingAt *time.Time `json:"oldest_pending_at,omitempty"`
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
}

type healthResponse struct {
	Status string `json:"status"`
	Service string `json:"service"`
	Database healthDatabaseResponse `json:"database"`
	Capture captureHealthResponse `json:"capture"`
}

func NewServer(db *storage.DB, keyring *security.Keyring, attachmentDirectory, token string, model embedding.Encoder) (*Server, error) {
	if db == nil {
		return nil, errors.New("API requires an open database")
	}
	if err := ValidateToken(token); err != nil {
		return nil, err
	}
	attachments, err := storage.NewAttachmentStore(db, attachmentDirectory)
	if err != nil {
		return nil, fmt.Errorf("initialize API attachment storage: %w", err)
	}
	engine, err := policy.NewEngine(db)
	if err != nil {
		return nil, fmt.Errorf("initialize API policy engine: %w", err)
	}
	return &Server{
		db: db, keyring: keyring, attachments: attachments, model: model,
		indexRequested: make(chan struct{}, 1),
		policy: engine, token: []byte(strings.TrimSpace(token)),
	}, nil
}

func (s *Server) Handler() http.Handler {
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/v1/health", s.health)
	apiMux.HandleFunc("GET /api/v1/system", s.system)
	apiMux.HandleFunc("PUT /api/v1/system/settings", s.updateSettings)
	apiMux.HandleFunc("POST /api/v1/system/check", s.checkDatabase)
	apiMux.HandleFunc("GET /api/v1/backups", s.listBackups)
	apiMux.HandleFunc("POST /api/v1/backups/preview", s.backupHandler(s.previewBackup))
	apiMux.HandleFunc("POST /api/v1/backups/confirm", s.backupHandler(s.confirmBackup))
	apiMux.HandleFunc("POST /api/v1/backups/{id}/verify", s.backupHandler(s.verifyBackup))
	apiMux.HandleFunc("GET /api/v1/documents", s.listDocuments)
	apiMux.HandleFunc("POST /api/v1/documents", s.createDocument)
	apiMux.HandleFunc("GET /api/v1/documents/{id}", s.getDocument)
	apiMux.HandleFunc("PUT /api/v1/documents/{id}", s.updateDocument)
	apiMux.HandleFunc("GET /api/v1/tasks", s.listTasks)
	apiMux.HandleFunc("POST /api/v1/tasks", s.createTask)
	apiMux.HandleFunc("GET /api/v1/tasks/{id}", s.getTask)
	apiMux.HandleFunc("PUT /api/v1/tasks/{id}", s.updateTask)
	apiMux.HandleFunc("POST /api/v1/tasks/{id}/archive", s.archiveTask)
	apiMux.HandleFunc("GET /api/v1/search", s.search)
	apiMux.HandleFunc("POST /api/v1/search/private", s.privateSearch)
	apiMux.HandleFunc("GET /api/v1/skills", s.skillsHandler)
	apiMux.HandleFunc("GET /api/v1/skills/{name}", s.skillsHandler)
	apiMux.HandleFunc("PUT /api/v1/skills/{name}", s.skillsHandler)
	apiMux.HandleFunc("GET /api/v1/history", s.listInteractionHistory)
	apiMux.HandleFunc("POST /api/v1/memories/pending", s.createPendingMemory)
	apiMux.HandleFunc("GET /api/v1/memories/pending", s.listPendingMemories)
	apiMux.HandleFunc("POST /api/v1/memories/{id}/confirm", s.confirmMemory)
	apiMux.HandleFunc("POST /api/v1/memories/{id}/discard", s.discardMemory)
	apiMux.HandleFunc("GET /api/v1/audit", s.listAuditEntries)
	apiMux.HandleFunc("GET /api/v1/daily-logs/{date}", s.getDailyLog)
	apiMux.HandleFunc("POST /api/v1/daily-logs/{date}/entries", s.appendDailyLogEntry)
	apiMux.HandleFunc("GET /api/v1/attachments", s.listAttachments)
	apiMux.HandleFunc("POST /api/v1/attachments", s.uploadAttachment)
	apiMux.HandleFunc("GET /api/v1/attachments/{id}", s.downloadAttachment)
	root := http.NewServeMux()
	root.Handle("/api/v1/", s.authenticate(apiMux))
	root.Handle("/", embeddedWebHandler())
	return s.secureHeaders(root)
}

func (s *Server) secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(header, prefix) {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		provided := []byte(strings.TrimSpace(strings.TrimPrefix(header, prefix)))
		if len(provided) != len(s.token) || subtle.ConstantTimeCompare(provided, s.token) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := r.Context().Err(); err != nil {
		writeError(w, http.StatusRequestTimeout, "request cancelled")
		return
	}

	schema, err := s.db.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database health check failed")
		return
	}

	response := healthResponse{
		Status: "ok",
		Service: "pico-personal",
		Database: healthDatabaseResponse{
			Status: "ok",
			SchemaVersion: schema.CurrentVersion,
			AppliedMigrations: schema.AppliedMigrations,
		},
	}
	if !schema.Initialized {
		response.Status = "degraded"
		response.Database.Status = "not_initialized"
		writeJSON(w, http.StatusServiceUnavailable, response)
		return
	}

	capture, err := s.db.CaptureHealth(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "capture health check failed")
		return
	}
	response.Capture = captureHealthResponse{
		Pending: capture.Pending,
		Retrying: capture.Retrying,
		Failed: capture.Failed,
		Resolved: capture.Resolved,
		OldestPendingAt: capture.OldestPendingAt,
		LastFailureAt: capture.LastFailureAt,
	}
	if capture.Failed > 0 {
		response.Status = "degraded"
	}

	writeJSON(w, http.StatusOK, response)
}

func (s *Server) authorize(ctx context.Context, action policy.Action, resourceType, resourceID, classification string) error {
	if resourceID == "" {
		resourceID = "collection"
	}
	decision, err := s.policy.Evaluate(ctx, policy.Request{
		Principal: policy.PrincipalAdmin,
		Action: action,
		ResourceType: resourceType,
		ResourceID: policy.ResourceRef(resourceID),
		Classification: classification,
	})
	if err != nil {
		return fmt.Errorf("evaluate API access policy: %w", err)
	}
	if decision.Allowed {
		return nil
	}
	if decision.RequiresApproval {
		return errApprovalRequired
	}
	return errPolicyDenied
}

var (
	errPolicyDenied = errors.New("operation denied by policy")
	errApprovalRequired = errors.New("operation requires owner approval")
	errInvalidRequest = errors.New("invalid request")
)

func (s *Server) listDocuments(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pageParameters(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	records, err := s.db.ListDocuments(r.Context(), storage.DocumentFilter{
		Folder:r.URL.Query().Get("folder"), ExcludeSecret:true, Limit:limit, Offset:offset,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	result := make([]documentResponse, 0, len(records))
	for _, record := range records {
		if record.Classification == "secret" {
			continue
		}
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "document", record.ID, record.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		result = append(result, mapDocument(record))
	}
	if len(records) == 0 {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "document", "", "normal"); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) createDocument(w http.ResponseWriter, r *http.Request) {
	var input documentRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	if input.Title == "" || !validClassification(input.Classification, true) {
		writeError(w, http.StatusBadRequest, "title and a normal or sensitive classification are required")
		return
	}
	id, err := newID("doc_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create document")
		return
	}
	classification := input.Classification
	if classification == "" {
		classification = "normal"
	}
	if err := validateFolder(input.Folder); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "document", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	record, err := s.db.CreateDocument(r.Context(), storage.DocumentInput{
		ID:id, Title:input.Title, Folder:input.Folder, Content:input.Content,
		Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, mapDocument(record))
}

func (s *Server) getDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	classification, err := s.db.GetDocumentClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "document", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	record, err := s.db.GetDocument(r.Context(), id, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if record.Classification == "secret" {
		writeError(w, http.StatusForbidden, "secret records are not available through the content API")
		return
	}
	writeJSON(w, http.StatusOK, mapDocument(record))
}

func (s *Server) updateDocument(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	currentClassification, err := s.db.GetDocumentClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	var input documentRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	if input.Title == "" {
		writeError(w, http.StatusBadRequest, "title is required")
		return
	}
	classification := currentClassification
	if input.Classification != "" {
		if !validClassification(input.Classification, false) {
			writeError(w, http.StatusBadRequest, "classification must be normal or sensitive")
			return
		}
		classification = input.Classification
	}
	if currentClassification == "secret" {
		writeError(w, http.StatusForbidden, "secret records cannot be changed through the content API")
		return
	}
	if err := validateFolder(input.Folder); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "document", id, currentClassification); err != nil {
		writePolicyError(w, err)
		return
	}
	if classification != currentClassification {
		if err := s.authorize(r.Context(), policy.ActionLocalWrite, "document", id, classification); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	record, err := s.db.UpdateDocument(r.Context(), storage.DocumentInput{
		ID:id, Title:input.Title, Folder:input.Folder, Content:input.Content,
		Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mapDocument(record))
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pageParameters(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validTaskStatus(r.URL.Query().Get("status"), true) {
		writeError(w, http.StatusBadRequest, "status is invalid")
		return
	}
	records, err := s.db.ListTasks(r.Context(), storage.TaskFilter{
		Status:r.URL.Query().Get("status"), ExcludeSecret:true, Limit:limit, Offset:offset,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	result := make([]taskResponse, 0, len(records))
	for _, record := range records {
		if record.Classification == "secret" {
			continue
		}
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "task", record.ID, record.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		result = append(result, mapTask(record))
	}
	if len(records) == 0 {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "task", "", "normal"); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var input taskRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	if input.Title == "" || !validClassification(input.Classification, true) || !validTaskStatus(input.Status, true) {
		writeError(w, http.StatusBadRequest, "title, valid status and a normal or sensitive classification are required")
		return
	}
	id, err := newID("task_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create task")
		return
	}
	classification := input.Classification
	if classification == "" {
		classification = "normal"
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "task", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	due := time.Time{}
	if input.DueAt != nil {
		due = input.DueAt.UTC()
	}
	record, err := s.db.CreateTask(r.Context(), storage.TaskInput{
		ID:id, Title:input.Title, Details:input.Details, Status:input.Status,
		DueAt:due, Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, mapTask(record))
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	classification, err := s.db.GetTaskClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "task", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	record, err := s.db.GetTask(r.Context(), id, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if record.Classification == "secret" {
		writeError(w, http.StatusForbidden, "secret records are not available through the content API")
		return
	}
	writeJSON(w, http.StatusOK, mapTask(record))
}

func (s *Server) updateTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	currentClassification, err := s.db.GetTaskClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	var input taskRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input.Title = strings.TrimSpace(input.Title)
	if input.Title == "" || !validTaskStatus(input.Status, false) {
		writeError(w, http.StatusBadRequest, "title and valid status are required")
		return
	}
	classification := currentClassification
	if input.Classification != "" {
		if !validClassification(input.Classification, false) {
			writeError(w, http.StatusBadRequest, "classification must be normal or sensitive")
			return
		}
		classification = input.Classification
	}
	if currentClassification == "secret" {
		writeError(w, http.StatusForbidden, "secret tasks cannot be changed through the content API")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "task", id, currentClassification); err != nil {
		writePolicyError(w, err)
		return
	}
	if classification != currentClassification {
		if err := s.authorize(r.Context(), policy.ActionLocalWrite, "task", id, classification); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	due := time.Time{}
	if input.DueAt != nil {
		due = input.DueAt.UTC()
	}
	record, err := s.db.UpdateTask(r.Context(), storage.TaskInput{
		ID:id, Title:input.Title, Details:input.Details, Status:input.Status,
		DueAt:due, Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mapTask(record))
}

func (s *Server) archiveTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	classification, err := s.db.GetTaskClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if classification == "secret" {
		writeError(w, http.StatusForbidden, "secret tasks cannot be changed through the content API")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "task", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	if err := s.db.ArchiveTask(r.Context(), id); err != nil {
		writeStorageError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// IndexRequests coalesces confirmations while the worker is busy.
func (s *Server) IndexRequests() <-chan struct{} { return s.indexRequested }

func (s *Server) createPendingMemory(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Topic string `json:"topic"`
		Content string `json:"content"`
		Classification string `json:"classification"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid memory candidate")
		return
	}
	input.Content = strings.TrimSpace(input.Content)
	input.Topic = strings.TrimSpace(input.Topic)
	if input.Content == "" || len(input.Content) > 16384 || len(input.Topic) > 512 ||
		!validClassification(input.Classification, false) {
		writeError(w, http.StatusBadRequest, "provide a short memory and an explicit normal or sensitive classification")
		return
	}
	id, err := newID("mem_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create memory")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "memory", id, input.Classification); err != nil {
		writePolicyError(w, err)
		return
	}
	_, err = s.db.CreatePendingMemory(r.Context(), storage.MemoryInput{
		ID: id, Type: "fact", Topic: input.Topic, Content: input.Content, Classification: input.Classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) listPendingMemories(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}

	references, err := s.db.ListPendingMemoryReferences(r.Context(), limit)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	result := make([]memoryReviewResponse, 0, len(references))
	for _, reference := range references {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "memory", reference.ID, reference.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		record, err := s.db.GetMemory(r.Context(), reference.ID, s.keyring)
		if err != nil {
			writeStorageError(w, err)
			return
		}
		// A pending record may have changed while the list was being read.
		// Do not disclose a record whose state or classification no longer
		// matches the metadata that was authorized above.
		if record.State != "pending" || record.Classification != reference.Classification {
			continue
		}
		result = append(result, mapMemoryReview(record))
	}
	if len(references) == 0 {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "memory", "", "normal"); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) confirmMemory(w http.ResponseWriter, r *http.Request) {
	s.reviewMemoryDecision(w, r, true)
}

func (s *Server) discardMemory(w http.ResponseWriter, r *http.Request) {
	s.reviewMemoryDecision(w, r, false)
}

func (s *Server) reviewMemoryDecision(w http.ResponseWriter, r *http.Request, confirm bool) {
	id := r.PathValue("id")
	classification, err := s.db.GetMemoryClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "memory", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	if confirm {
		err = s.db.ConfirmMemory(r.Context(), id)
	} else {
		err = s.db.DiscardMemory(r.Context(), id)
	}
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if confirm && classification == "normal" && s.model != nil {
		select {
		case s.indexRequested <- struct{}{}:
		default:
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listInteractionHistory(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pageParameters(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if offset > 1_000_000 {
		writeError(w, http.StatusBadRequest, "offset must be between 0 and 1000000")
		return
	}

	references, hasMore, err := s.db.ListInteractionEventReferences(r.Context(), limit, offset)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	result := make([]historyEventResponse, 0, len(references))
	for _, reference := range references {
		if reference.Classification != "normal" && reference.Classification != "sensitive" {
			continue
		}
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "interaction_event", reference.ID, reference.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		record, err := s.db.GetInteractionEvent(r.Context(), reference.ID, s.keyring)
		if errors.Is(err, storage.ErrInteractionEventNotFound) {
			continue
		}
		if err != nil {
			writeStorageError(w, err)
			return
		}
		// Re-check the classification read with the payload. Never return an
		// event if it changed after the policy decision or became secret.
		if record.Classification != reference.Classification ||
			(record.Classification != "normal" && record.Classification != "sensitive") {
			continue
		}
		safeContent := security.SanitizeText(record.Content).Text
		contentRunes := []rune(safeContent)
		if len(contentRunes) > 8_000 {
			safeContent = string(contentRunes[:8_000]) + "\n[Conteúdo truncado]"
		}
		referenceMAC := hmac.New(sha256.New, s.token)
		_, _ = referenceMAC.Write([]byte("interaction-history-reference\x00"))
		_, _ = referenceMAC.Write([]byte(record.ID))
		result = append(result, historyEventResponse{
			// The UI receives a keyed reference, never the stored/upstream event ID.
			ID: hex.EncodeToString(referenceMAC.Sum(nil)),
			EventType: record.EventType,
			Actor: record.Actor,
			Content: safeContent,
			Classification: record.Classification,
			Channel: safeAuditIdentifier(record.Channel),
			CreatedAt: record.CreatedAt,
		})
	}
	if len(references) == 0 && offset == 0 {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "interaction_event", "", "normal"); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, historyPageResponse{
		Events: result, Limit: limit, Offset: offset, HasMore: hasMore,
	})
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "search", "", "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	settings, err := s.db.ConsoleSettings(r.Context())
	if err != nil {
		writeStorageError(w, err)
		return
	}
	model := s.model
	if !settings.HybridSearch {
		model = nil
	}
	limit := settings.SearchLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	documents, err := s.db.SearchDocuments(r.Context(), query, limit, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	tasks, err := s.db.SearchTasks(r.Context(), query, limit, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	attachments, err := s.attachments.Search(r.Context(), query, limit)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	memories, err := s.db.SearchHybridMemoriesAt(r.Context(), query, time.Now().UTC(), limit, model)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	response := searchResponse{
		Memories: make([]memorySearchResult, 0, len(memories)),
		SemanticEnabled: model != nil,
		Documents: make([]documentResponse, 0, len(documents)),
		Tasks: make([]taskResponse, 0, len(tasks)),
		Attachments: make([]attachmentResponse, 0, len(attachments)),
	}
	for _, record := range memories {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "memory", record.ID, record.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		response.Memories = append(response.Memories, memorySearchResult{
			ID: record.ID, Topic: record.Topic, Content: record.Content,
		})
	}
	for _, record := range documents {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "document", record.ID, record.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		response.Documents = append(response.Documents, mapDocument(record))
	}
	for _, record := range tasks {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "task", record.ID, record.Classification); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		response.Tasks = append(response.Tasks, mapTask(record))
	}
	for _, record := range attachments {
		if err := s.attachmentRead(r.Context(), storage.AttachmentRef{ID:record.ID, DocumentID:record.DocumentID, Classification:record.Classification}); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		response.Attachments = append(response.Attachments, mapAttachment(record))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) listAuditEntries(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit, offset := 50, 0
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	if raw := query.Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > 1000000 {
			writeError(w, http.StatusBadRequest, "offset must be between 0 and 1000000")
			return
		}
		offset = parsed
	}
	since, err := parseAuditTime(query.Get("since"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "since must be an RFC 3339 timestamp")
		return
	}
	until, err := parseAuditTime(query.Get("until"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "until must be an RFC 3339 timestamp")
		return
	}
	if since != nil && until != nil && since.After(*until) {
		writeError(w, http.StatusBadRequest, "since must not be after until")
		return
	}
	filter := storage.AuditFilter{
		Principal: strings.TrimSpace(query.Get("principal")),
		Action: strings.TrimSpace(query.Get("action")),
		ResourceType: strings.TrimSpace(query.Get("resource_type")),
		Decision: strings.TrimSpace(query.Get("decision")),
		Since: since, Until: until, Limit: limit, Offset: offset,
	}
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "audit_log", "collection", "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	entries, total, err := s.db.SearchAuditEntries(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid audit query")
		return
	}
	response := auditPageResponse{
		Entries: make([]auditResponse, 0, len(entries)),
		Total: total, Limit: limit, Offset: offset,
	}
	for _, entry := range entries {
		response.Entries = append(response.Entries, mapAuditEntry(entry))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) getDailyLog(w http.ResponseWriter, r *http.Request) {
	date := r.PathValue("date")
	if !validDailyLogDate(date) {
		writeError(w, http.StatusBadRequest, "date must use YYYY-MM-DD")
		return
	}
	id := "daily-" + date
	classification, err := s.db.GetDocumentClassification(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "daily_log", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	record, err := s.db.GetDailyLog(r.Context(), date, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if record.Classification == "secret" {
		writeError(w, http.StatusForbidden, "secret daily logs are not available through the content API")
		return
	}
	writeJSON(w, http.StatusOK, mapDocument(record))
}

func (s *Server) appendDailyLogEntry(w http.ResponseWriter, r *http.Request) {
	date := r.PathValue("date")
	if !validDailyLogDate(date) {
		writeError(w, http.StatusBadRequest, "date must use YYYY-MM-DD")
		return
	}
	var input dailyLogEntryRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(input.ID) == "" || strings.TrimSpace(input.Content) == "" {
		writeError(w, http.StatusBadRequest, "entry id and content are required")
		return
	}
	classification := input.Classification
	current, classificationErr := s.db.GetDocumentClassification(r.Context(), "daily-"+date)
	if classificationErr == nil {
		if current == "secret" {
			writeError(w, http.StatusForbidden, "secret daily logs cannot be changed through the content API")
			return
		}
		classification = current
	} else if !errors.Is(classificationErr, storage.ErrDocumentNotFound) {
		writeStorageError(w, classificationErr)
		return
	}
	if classification == "" {
		classification = "normal"
	}
	if !validClassification(classification, false) {
		writeError(w, http.StatusBadRequest, "classification must be normal or sensitive")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "daily_log", "daily-"+date, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	record, appended, err := s.db.AppendDailyLogEntry(r.Context(), storage.DailyLogEntryInput{
		ID:input.ID, Date:date, Content:input.Content, Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	status := http.StatusOK
	if appended {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"document":mapDocument(record), "appended":appended})
}

func (s *Server) uploadAttachment(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAttachmentBytes+(1<<20))
	if err := r.ParseMultipartForm(maxAttachmentBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart body or attachment exceeds 25 MiB")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "multipart field 'file' is required")
		return
	}
	defer file.Close()
	if strings.TrimSpace(header.Filename) == "" {
		writeError(w, http.StatusBadRequest, "attachment filename is required")
		return
	}
	content, err := io.ReadAll(io.LimitReader(file, maxAttachmentBytes+1))
	if err != nil || len(content) > maxAttachmentBytes {
		writeError(w, http.StatusBadRequest, "attachment exceeds 25 MiB")
		return
	}
	classification := r.FormValue("classification")
	documentID := strings.TrimSpace(r.FormValue("document_id"))
	if documentID != "" {
		parentClassification, err := s.db.GetDocumentClassification(r.Context(), documentID)
		if err != nil {
			writeStorageError(w, err)
			return
		}
		if parentClassification == "secret" {
			writeError(w, http.StatusForbidden, "attachments cannot be added to secret documents through the content API")
			return
		}
		if err := s.authorize(r.Context(), policy.ActionLocalWrite, "document", documentID, parentClassification); err != nil {
			writePolicyError(w, err)
			return
		}
		if classification == "" || classificationRank(parentClassification) > classificationRank(classification) {
			classification = parentClassification
		} else if classification != parentClassification && validClassification(classification, false) {
			if err := s.authorize(r.Context(), policy.ActionLocalWrite, "document", documentID, classification); err != nil {
				writePolicyError(w, err)
				return
			}
		}
	}
	if classification == "" {
		classification = "normal"
	}
	if !validClassification(classification, false) {
		writeError(w, http.StatusBadRequest, "classification must be normal or sensitive")
		return
	}
	id, err := newID("att_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create attachment")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "attachment", id, classification); err != nil {
		writePolicyError(w, err)
		return
	}
	mediaType, _, mediaErr := mime.ParseMediaType(header.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType == "" {
		mediaType = http.DetectContentType(content)
	}
	record, err := s.attachments.Save(r.Context(), storage.AttachmentInput{
		ID:id, DocumentID:documentID, FileName:header.Filename,
		MediaType:mediaType, Content:content, Classification:classification,
	}, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, mapAttachment(record))
}

func (s *Server) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ref, err := s.db.AttachmentRef(r.Context(), id)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if err := s.attachmentRead(r.Context(), ref); err != nil {
		writePolicyError(w, err)
		return
	}
	record, err := s.attachments.Get(r.Context(), id, s.keyring)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	if record.Classification != ref.Classification || record.DocumentID != ref.DocumentID || record.Classification == "secret" {
		writeError(w, http.StatusForbidden, "secret attachments are not available through the content API")
		return
	}
	contentType, _, mediaErr := mime.ParseMediaType(record.MediaType)
	if mediaErr != nil || contentType == "" {
		contentType = "application/octet-stream"
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename":record.FileName})
	if disposition == "" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Length", strconv.Itoa(len(record.Content)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(record.Content)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("%w: %v", errInvalidRequest, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: request must contain one JSON value", errInvalidRequest)
	}
	return nil
}

func pageParameters(r *http.Request) (int, int, error) {
	limit, offset := 50, 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			return 0, 0, errors.New("limit must be between 1 and 200")
		}
		limit = parsed
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return 0, 0, errors.New("offset must be zero or greater")
		}
		offset = parsed
	}
	return limit, offset, nil
}

func validDailyLogDate(value string) bool {
	parsed, err := time.Parse("2006-01-02", value)
	return err == nil && parsed.Format("2006-01-02") == value
}

func validateFolder(folder string) error {
	if strings.ContainsRune(folder, 0) || strings.Contains(folder, "\\") || strings.HasPrefix(folder, "/") {
		return errors.New("folder must be a relative logical path")
	}
	for _, segment := range strings.Split(folder, "/") {
		if segment == "." || segment == ".." {
			return errors.New("folder cannot contain dot path segments")
		}
	}
	return nil
}

func validTaskStatus(value string, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	switch value {
	case "open", "in_progress", "completed", "cancelled", "archived":
		return true
	default:
		return false
	}
}

func parseAuditTime(value string) (*time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, err
	}
	utc := parsed.UTC()
	return &utc, nil
}

func mapAuditEntry(entry storage.AuditEntry) auditResponse {
	details := safeAuditDetails(entry.DetailsJSON)
	classification := auditEntryClassification(entry.DetailsJSON)
	resourceID := ""
	destination := ""
	if classification == "normal" {
		resourceID = safeAuditIdentifier(entry.ResourceID)
		destination = safeAuditText(entry.Destination)
	}
	digest := ""
	if len(entry.OperationDigest) == 64 {
		if decoded, err := hex.DecodeString(entry.OperationDigest); err == nil && len(decoded) == 32 {
			digest = strings.ToLower(entry.OperationDigest)
		}
	}
	return auditResponse{
		ID: safeAuditIdentifier(entry.ID),
		Principal: safeAuditIdentifier(entry.Principal),
		Action: safeAuditIdentifier(entry.Action),
		ResourceType: safeAuditIdentifier(entry.ResourceType),
		ResourceID: resourceID,
		Decision: safeAuditIdentifier(entry.Decision),
		Reason: safeAuditText(entry.Reason),
		Destination: destination,
		OperationDigest: digest,
		CreatedAt: entry.CreatedAt.UTC(),
		Details: details,
	}
}

func auditEntryClassification(raw string) string {
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil || decoded == nil {
		return ""
	}
	classification, ok := decoded["classification"].(string)
	if !ok {
		return ""
	}
	switch classification {
	case "normal", "sensitive", "secret":
		return classification
	default:
		return ""
	}
}

func safeAuditIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return ""
	}
	sanitized := security.SanitizeText(value)
	if sanitized.SecretRedacted || sanitized.Sensitive {
		return ""
	}
	value = sanitized.Text
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("_-.:/", r) {
			continue
		}
		return ""
	}
	return value
}

func safeAuditText(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	if len(value) > 4096 {
		return "[REDACTED]"
	}
	result := security.SanitizeText(value)
	if result.SecretRedacted || result.Sensitive {
		return "[REDACTED]"
	}
	if len(result.Text) > 240 {
		return result.Text[:240]
	}
	return result.Text
}

func safeAuditDetails(raw string) map[string]string {
	if len(raw) > 4096 {
		return nil
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil || decoded == nil {
		return nil
	}
	allowed := map[string]struct{}{
		"classification": {}, "policy_id": {}, "grant_id": {},
		"tool": {}, "action": {}, "resource": {},
	}
	result := make(map[string]string)
	for key, value := range decoded {
		if _, ok := allowed[key]; !ok {
			continue
		}
		textValue, ok := value.(string)
		if !ok || len(textValue) > 128 {
			continue
		}
		if key == "classification" {
			if textValue != "normal" && textValue != "sensitive" && textValue != "secret" {
				continue
			}
			result[key] = textValue
			continue
		}
		identifier := safeAuditIdentifier(textValue)
		if identifier == "" {
			continue
		}
		result[key] = identifier
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func validClassification(value string, allowEmpty bool) bool {
	if value == "" && allowEmpty {
		return true
	}
	return value == "normal" || value == "sensitive"
}

func classificationRank(value string) int {
	switch value {
	case "normal":
		return 1
	case "sensitive":
		return 2
	case "secret":
		return 3
	default:
		return 0
	}
}

func newID(prefix string) (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate API record ID: %w", err)
	}
	return prefix + hex.EncodeToString(random), nil
}

func mapMemoryReview(record storage.MemoryRecord) memoryReviewResponse {
	return memoryReviewResponse{
		ID: record.ID, Type: record.Type, Topic: record.Topic, Content: record.Content,
		Classification: record.Classification, AgentAccess: record.AgentAccess,
		Confidence: record.Confidence, CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
}

func mapDocument(record storage.DocumentRecord) documentResponse {
	return documentResponse{
		ID:record.ID, Title:record.Title, Folder:record.Folder, Content:record.Content,
		Classification:record.Classification, AgentAccess:record.AgentAccess,
		ContentHash:record.ContentHash, CreatedAt:record.CreatedAt, UpdatedAt:record.UpdatedAt,
	}
}

func mapTask(record storage.TaskRecord) taskResponse {
	return taskResponse{
		ID:record.ID, Title:record.Title, Details:record.Details, Status:record.Status,
		DueAt:record.DueAt, CompletedAt:record.CompletedAt,
		Classification:record.Classification, AgentAccess:record.AgentAccess,
		CreatedAt:record.CreatedAt, UpdatedAt:record.UpdatedAt,
	}
}

func mapAttachment(record storage.AttachmentRecord) attachmentResponse {
	return attachmentResponse{
		ID:record.ID, Folder:record.Folder, DocumentID:record.DocumentID, FileName:record.FileName,
		MediaType:record.MediaType, SizeBytes:record.SizeBytes, SHA256:record.SHA256,
		Classification:record.Classification, CreatedAt:record.CreatedAt,
		DownloadURL:"/api/v1/attachments/"+url.PathEscape(record.ID),
	}
}

func writeStorageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrDocumentNotFound), errors.Is(err, storage.ErrTaskNotFound),
		errors.Is(err, storage.ErrAttachmentNotFound), errors.Is(err, storage.ErrMemoryNotFound):
		writeError(w, http.StatusNotFound, "record not found")
	case errors.Is(err, storage.ErrMemoryNotPending):
		writeError(w, http.StatusConflict, "memory is no longer pending")
	case errors.Is(err, storage.ErrDailyLogEntryConflict):
		writeError(w, http.StatusConflict, "daily log entry ID belongs to another date")
	case errors.Is(err, storage.ErrEmptySearchQuery):
		writeError(w, http.StatusBadRequest, "search query must contain at least one word")
	default:
		writeError(w, http.StatusInternalServerError, "storage operation failed")
	}
}

func writePolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errApprovalRequired):
		writeError(w, http.StatusConflict, "operation requires owner approval")
	case errors.Is(err, errPolicyDenied):
		writeError(w, http.StatusForbidden, "operation denied by policy")
	default:
		writeError(w, http.StatusInternalServerError, "policy evaluation failed")
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error":message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
