package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const testAPIToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func newAPITestServer(t *testing.T) (*Server, *storage.DB, *security.Keyring) {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("db.Migrate() error = %v", err)
	}
	keyring, err := security.NewKeyring("api-test-v1", bytes.Repeat([]byte{0x29}, 32))
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewKeyring() error = %v", err)
	}
	service, err := NewServer(db, keyring, filepath.Join(t.TempDir(), "attachments"), testAPIToken, nil)
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewServer() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return service, db, keyring
}

func apiRequest(handler http.Handler, method, target string, body io.Reader, authenticated bool) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, body)
	if authenticated {
		request.Header.Set("Authorization", "Bearer "+testAPIToken)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestBearerAuthenticationAndSecurityHeaders(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()

	unauthorized := apiRequest(handler, http.MethodGet, "/api/v1/health", nil, false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized health status = %d, want 401", unauthorized.Code)
	}
	if unauthorized.Header().Get("Cache-Control") != "no-store" ||
		unauthorized.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("security headers missing: %v", unauthorized.Header())
	}
	authorized := apiRequest(handler, http.MethodGet, "/api/v1/health", nil, true)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authorized health status = %d, body = %s", authorized.Code, authorized.Body.String())
	}

	wrong := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	wrong.Header.Set("Authorization", "Bearer "+strings.Repeat("B", len(testAPIToken)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, wrong)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer token status = %d, want 401", response.Code)
	}
}

func TestHealthReportsDatabaseAndCaptureQueue(t *testing.T) {
	service, db, keyring := newAPITestServer(t)
	if err := db.SaveCaptureFailure(context.Background(), storage.CaptureFailureInput{
		ID: "health-capture-1",
		EventKind: "hook.runtime_event",
		Payload: []byte(`{"event":"private-test-payload"}`),
		LastErrorCode: "storage_unavailable",
		NextAttemptAt: time.Now().UTC().Add(time.Hour),
	}, keyring); err != nil {
		t.Fatalf("SaveCaptureFailure() error = %v", err)
	}

	response := apiRequest(service.Handler(), http.MethodGet, "/api/v1/health", nil, true)
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d, body = %s", response.Code, response.Body.String())
	}
	var result healthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if result.Status != "ok" || result.Service != "pico-personal" {
		t.Fatalf("unexpected service health: %+v", result)
	}
	if result.Database.Status != "ok" || result.Database.SchemaVersion < 1 || result.Database.AppliedMigrations < 1 {
		t.Fatalf("database health is incomplete: %+v", result.Database)
	}
	if result.Capture.Pending != 1 || result.Capture.Retrying != 0 || result.Capture.Failed != 0 {
		t.Fatalf("unexpected capture queue health: %+v", result.Capture)
	}
	if strings.Contains(response.Body.String(), "private-test-payload") || strings.Contains(response.Body.String(), "health-capture-1") {
		t.Fatalf("health response exposed capture content or identifiers: %s", response.Body.String())
	}
}

func TestPendingMemoryReviewUsesPolicyAndPreservesLifecycle(t *testing.T) {
	service, db, keyring := newAPITestServer(t)
	ctx := context.Background()
	candidates := []storage.MemoryInput{
		{ID: "review-normal", Type: "fact", Topic: "project", Content: "PicoPersonal has a local owner console."},
		{ID: "review-sensitive", Type: "preference", Topic: "private", Content: "Sensitive memory content.", Classification: "sensitive"},
		{ID: "review-secret", Type: "fact", Topic: "secret", Content: "Secret memory content.", Classification: "secret"},
	}
	for _, candidate := range candidates {
		if _, err := db.CreatePendingMemory(ctx, candidate, keyring); err != nil {
			t.Fatalf("CreatePendingMemory(%s) error = %v", candidate.ID, err)
		}
	}

	unauthorized := apiRequest(service.Handler(), http.MethodGet, "/api/v1/memories/pending", nil, false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated memory review status = %d, want 401", unauthorized.Code)
	}
	listed := apiRequest(service.Handler(), http.MethodGet, "/api/v1/memories/pending?limit=20", nil, true)
	if listed.Code != http.StatusOK {
		t.Fatalf("pending memory list status = %d, body = %s", listed.Code, listed.Body.String())
	}
	var records []memoryReviewResponse
	if err := json.Unmarshal(listed.Body.Bytes(), &records); err != nil {
		t.Fatalf("decode pending memory list: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("pending memory count = %d, want normal and sensitive only: %+v", len(records), records)
	}
	foundNormal, foundSensitive := false, false
	for _, record := range records {
		switch record.ID {
		case "review-normal":
			foundNormal = record.Classification == "normal" && record.Content == "PicoPersonal has a local owner console."
		case "review-sensitive":
			foundSensitive = record.Classification == "sensitive" && record.Content == "Sensitive memory content."
		}
	}
	if !foundNormal || !foundSensitive {
		t.Fatalf("pending review records missing expected normal/sensitive memory: %+v", records)
	}
	if strings.Contains(listed.Body.String(), "review-secret") || strings.Contains(listed.Body.String(), "Secret memory content.") {
		t.Fatalf("secret memory was exposed by review API: %s", listed.Body.String())
	}
	invalidLimit := apiRequest(service.Handler(), http.MethodGet, "/api/v1/memories/pending?limit=201", nil, true)
	if invalidLimit.Code != http.StatusBadRequest {
		t.Fatalf("invalid pending memory limit status = %d, want 400", invalidLimit.Code)
	}

	confirmed := apiRequest(service.Handler(), http.MethodPost, "/api/v1/memories/review-normal/confirm", nil, true)
	if confirmed.Code != http.StatusNoContent {
		t.Fatalf("confirm memory status = %d, body = %s", confirmed.Code, confirmed.Body.String())
	}
	discarded := apiRequest(service.Handler(), http.MethodPost, "/api/v1/memories/review-sensitive/discard", nil, true)
	if discarded.Code != http.StatusNoContent {
		t.Fatalf("discard sensitive memory status = %d, body = %s", discarded.Code, discarded.Body.String())
	}
	secretDecision := apiRequest(service.Handler(), http.MethodPost, "/api/v1/memories/review-secret/confirm", nil, true)
	if secretDecision.Code != http.StatusForbidden {
		t.Fatalf("secret memory confirmation status = %d, want 403", secretDecision.Code)
	}
	repeated := apiRequest(service.Handler(), http.MethodPost, "/api/v1/memories/review-normal/confirm", nil, true)
	if repeated.Code != http.StatusConflict {
		t.Fatalf("repeated confirmation status = %d, want 409", repeated.Code)
	}

	for id, expectedState := range map[string]string{
		"review-normal": "confirmed",
		"review-sensitive": "discarded",
		"review-secret": "pending",
	} {
		record, err := db.GetMemory(ctx, id, keyring)
		if err != nil || record.State != expectedState {
			t.Fatalf("memory %q state = %q, expected %q (error %v)", id, record.State, expectedState, err)
		}
	}
	remaining := apiRequest(service.Handler(), http.MethodGet, "/api/v1/memories/pending", nil, true)
	if remaining.Code != http.StatusOK || strings.Contains(remaining.Body.String(), "review-normal") || strings.Contains(remaining.Body.String(), "review-sensitive") {
		t.Fatalf("resolved memories remained in the pending queue: status=%d body=%s", remaining.Code, remaining.Body.String())
	}
}

func TestPendingMemoryReviewRespectsExplicitReadDenial(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	ctx := context.Background()
	if _, err := db.CreatePendingMemory(ctx, storage.MemoryInput{
		ID: "review-denied", Type: "fact", Content: "This candidate must remain hidden.",
	}, nil); err != nil {
		t.Fatalf("CreatePendingMemory() error = %v", err)
	}
	digest := sha256.Sum256([]byte("review-denied"))
	resourceID := "r." + hex.EncodeToString(digest[:16])
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "deny-pending-memory-review", Principal: "admin", ResourceType: "memory",
		ResourceID: resourceID, Classification: "normal", Action: "local_read",
		Effect: "deny", Priority: 100, ConditionsJSON: "{}",
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() error = %v", err)
	}
	response := apiRequest(service.Handler(), http.MethodGet, "/api/v1/memories/pending", nil, true)
	if response.Code != http.StatusOK {
		t.Fatalf("memory review status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "review-denied") || strings.Contains(response.Body.String(), "This candidate must remain hidden.") {
		t.Fatalf("explicitly denied memory was exposed: %s", response.Body.String())
	}
}

func TestTokenFileIsGeneratedWithOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "pico-personal", "api.token")
	first, created, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("LoadOrCreateToken(first) error = %v", err)
	}
	if !created {
		t.Fatal("first token load did not report creation")
	}
	if err := ValidateToken(first); err != nil {
		t.Fatalf("generated token is invalid: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token mode = %o, want 0600", info.Mode().Perm())
	}
	second, created, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("LoadOrCreateToken(second) error = %v", err)
	}
	if created || second != first {
		t.Fatal("existing token was not loaded unchanged")
	}
}

func TestDocumentsTasksAndPolicyProtectedSecretRecords(t *testing.T) {
	service, db, keyring := newAPITestServer(t)
	handler := service.Handler()

	createDocument := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader(`{"title":"API architecture","folder":"projects/api","content":"Build authenticated endpoints."}`), true)
	if createDocument.Code != http.StatusCreated {
		t.Fatalf("create document status = %d, body = %s", createDocument.Code, createDocument.Body.String())
	}
	var document documentResponse
	if err := json.Unmarshal(createDocument.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode created document: %v", err)
	}
	if document.ID == "" || document.Title != "API architecture" || document.Content != "Build authenticated endpoints." {
		t.Fatalf("unexpected created document: %+v", document)
	}

	getDocument := apiRequest(handler, http.MethodGet, "/api/v1/documents/"+document.ID, nil, true)
	if getDocument.Code != http.StatusOK {
		t.Fatalf("get document status = %d, body = %s", getDocument.Code, getDocument.Body.String())
	}
	updateDocument := apiRequest(handler, http.MethodPut, "/api/v1/documents/"+document.ID,
		strings.NewReader("{\"title\":\"API architecture v2\",\"folder\":\"projects/api\",\"content\":\"Build authenticated endpoints with audit.\"}"), true)
	if updateDocument.Code != http.StatusOK {
		t.Fatalf("update document status = %d, body = %s", updateDocument.Code, updateDocument.Body.String())
	}
	var updatedDocument documentResponse
	if err := json.Unmarshal(updateDocument.Body.Bytes(), &updatedDocument); err != nil {
		t.Fatalf("decode updated document: %v", err)
	}
	if updatedDocument.Title != "API architecture v2" || updatedDocument.Content != "Build authenticated endpoints with audit." {
		t.Fatalf("document content was not updated: %+v", updatedDocument)
	}

	createTask := apiRequest(handler, http.MethodPost, "/api/v1/tasks",
		strings.NewReader(`{"title":"Review API tests","details":"Verify policy and auth","status":"open"}`), true)
	if createTask.Code != http.StatusCreated {
		t.Fatalf("create task status = %d, body = %s", createTask.Code, createTask.Body.String())
	}
	var task taskResponse
	if err := json.Unmarshal(createTask.Body.Bytes(), &task); err != nil {
		t.Fatalf("decode created task: %v", err)
	}
	if task.ID == "" || task.Status != "open" {
		t.Fatalf("unexpected created task: %+v", task)
	}
	updateTask := apiRequest(handler, http.MethodPut, "/api/v1/tasks/"+task.ID,
		strings.NewReader("{\"title\":\"Review API tests complete\",\"details\":\"Validated policy and auth\",\"status\":\"completed\"}"), true)
	if updateTask.Code != http.StatusOK {
		t.Fatalf("update task status = %d, body = %s", updateTask.Code, updateTask.Body.String())
	}
	var updatedTask taskResponse
	if err := json.Unmarshal(updateTask.Body.Bytes(), &updatedTask); err != nil {
		t.Fatalf("decode updated task: %v", err)
	}
	if updatedTask.Status != "completed" || updatedTask.CompletedAt == nil {
		t.Fatalf("updated task state is incomplete: %+v", updatedTask)
	}
	archiveTask := apiRequest(handler, http.MethodPost, "/api/v1/tasks/"+task.ID+"/archive", nil, true)
	if archiveTask.Code != http.StatusNoContent {
		t.Fatalf("archive task status = %d, body = %s", archiveTask.Code, archiveTask.Body.String())
	}

	search := apiRequest(handler, http.MethodGet, "/api/v1/search?q=authenticated+endpoints", nil, true)
	if search.Code != http.StatusOK {
		t.Fatalf("search status = %d, body = %s", search.Code, search.Body.String())
	}
	var results searchResponse
	if err := json.Unmarshal(search.Body.Bytes(), &results); err != nil {
		t.Fatalf("decode search response: %v", err)
	}
	if len(results.Documents) != 1 || results.Documents[0].ID != document.ID {
		t.Fatalf("search documents = %+v", results.Documents)
	}

	if _, err := db.CreateDocument(context.Background(), storage.DocumentInput{
		ID:"secret-document", Title:"Vault", Content:"secret value",
		Classification:"secret",
	}, keyring); err != nil {
		t.Fatalf("create test secret document: %v", err)
	}
	secretRead := apiRequest(handler, http.MethodGet, "/api/v1/documents/secret-document", nil, true)
	if secretRead.Code != http.StatusForbidden {
		t.Fatalf("secret read status = %d, want 403", secretRead.Code)
	}
	secretUpdate := apiRequest(handler, http.MethodPut, "/api/v1/documents/secret-document",
		strings.NewReader(`{"title":"Vault changed","content":"new secret value"}`), true)
	if secretUpdate.Code != http.StatusForbidden {
		t.Fatalf("secret update status = %d, want 403", secretUpdate.Code)
	}
	list := apiRequest(handler, http.MethodGet, "/api/v1/documents", nil, true)
	if list.Code != http.StatusOK {
		t.Fatalf("list documents status = %d, body = %s", list.Code, list.Body.String())
	}
	if strings.Contains(list.Body.String(), "secret value") || strings.Contains(list.Body.String(), "secret-document") {
		t.Fatal("secret document was returned from the collection API")
	}
}

func TestSensitiveContentCanBeReadLocallyButIsEncryptedAtRest(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	handler := service.Handler()
	response := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader(`{"title":"Private note","folder":"private","content":"personal sensitive text","classification":"sensitive"}`), true)
	if response.Code != http.StatusCreated {
		t.Fatalf("create sensitive document status = %d, body = %s", response.Code, response.Body.String())
	}
	var record documentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &record); err != nil {
		t.Fatalf("decode sensitive document: %v", err)
	}
	classification, err := db.GetDocumentClassification(context.Background(), record.ID)
	if err != nil || classification != "sensitive" {
		t.Fatalf("sensitive document classification = %q, error = %v", classification, err)
	}
	if _, err := db.GetDocument(context.Background(), record.ID, nil); err == nil {
		t.Fatal("sensitive document was readable without the keyring")
	}
	read := apiRequest(handler, http.MethodGet, "/api/v1/documents/"+record.ID, nil, true)
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), "personal sensitive text") {
		t.Fatalf("local sensitive read status = %d, body = %s", read.Code, read.Body.String())
	}
	updated := apiRequest(handler, http.MethodPut, "/api/v1/documents/"+record.ID,
		strings.NewReader(`{"title":"Private note updated","folder":"private","content":"updated private text"}`), true)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"classification":"sensitive"`) {
		t.Fatalf("sensitive document update status = %d, body = %s", updated.Code, updated.Body.String())
	}
	readUpdated := apiRequest(handler, http.MethodGet, "/api/v1/documents/"+record.ID, nil, true)
	if readUpdated.Code != http.StatusOK || !strings.Contains(readUpdated.Body.String(), "updated private text") {
		t.Fatalf("updated sensitive document read status = %d, body = %s", readUpdated.Code, readUpdated.Body.String())
	}
	if _, err := db.GetDocument(context.Background(), record.ID, nil); err == nil {
		t.Fatal("updated sensitive document became readable without the keyring")
	}
}

func TestAttachmentInheritsSensitiveParentClassification(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()
	doc := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader("{\"title\":\"Private parent\",\"content\":\"private\",\"classification\":\"sensitive\"}"), true)
	if doc.Code != http.StatusCreated {
		t.Fatalf("create sensitive parent status = %d, body = %s", doc.Code, doc.Body.String())
	}
	var parent documentResponse
	if err := json.Unmarshal(doc.Body.Bytes(), &parent); err != nil {
		t.Fatalf("decode sensitive parent: %v", err)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "private.txt")
	if err != nil {
		t.Fatalf("CreateFormFile() error = %v", err)
	}
	_, _ = part.Write([]byte("private attachment"))
	_ = writer.WriteField("document_id", parent.ID)
	_ = writer.WriteField("classification", "normal")
	_ = writer.Close()

	request := httptest.NewRequest(http.MethodPost, "/api/v1/attachments", &body)
	request.Header.Set("Authorization", "Bearer "+testAPIToken)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("upload attachment status = %d, body = %s", response.Code, response.Body.String())
	}
	var attachment attachmentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &attachment); err != nil {
		t.Fatalf("decode attachment response: %v", err)
	}
	if attachment.Classification != "sensitive" {
		t.Fatalf("attachment classification = %q, want sensitive", attachment.Classification)
	}
}

func TestDailyLogEndpointsAreIdempotent(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()
	body := `{"id":"telegram-event-1","content":"Added through the local API."}`
	first := apiRequest(handler, http.MethodPost, "/api/v1/daily-logs/2027-01-01/entries", strings.NewReader(body), true)
	if first.Code != http.StatusCreated {
		t.Fatalf("first daily log append status = %d, body = %s", first.Code, first.Body.String())
	}
	second := apiRequest(handler, http.MethodPost, "/api/v1/daily-logs/2027-01-01/entries", strings.NewReader(body), true)
	if second.Code != http.StatusOK {
		t.Fatalf("duplicate daily log append status = %d, body = %s", second.Code, second.Body.String())
	}
	var duplicate struct {
		Appended bool `json:"appended"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &duplicate); err != nil {
		t.Fatalf("decode duplicate response: %v", err)
	}
	if duplicate.Appended {
		t.Fatal("duplicate daily log event was appended twice")
	}
	invalidDate := apiRequest(handler, http.MethodGet, "/api/v1/daily-logs/2027-1-1", nil, true)
	if invalidDate.Code != http.StatusBadRequest {
		t.Fatalf("invalid daily log date status = %d, want 400", invalidDate.Code)
	}
}

func TestAttachmentUploadAndDownload(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "notes.txt")
	if err != nil {
		t.Fatalf("CreateFormFile() error = %v", err)
	}
	_, _ = part.Write([]byte("attachment data"))
	if err := writer.WriteField("classification", "normal"); err != nil {
		t.Fatalf("WriteField() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("multipart Close() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/attachments", &body)
	request.Header.Set("Authorization", "Bearer "+testAPIToken)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("attachment upload status = %d, body = %s", response.Code, response.Body.String())
	}
	var attachment attachmentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &attachment); err != nil {
		t.Fatalf("decode attachment response: %v", err)
	}
	download := apiRequest(handler, http.MethodGet, attachment.DownloadURL, nil, true)
	if download.Code != http.StatusOK {
		t.Fatalf("attachment download status = %d, body = %s", download.Code, download.Body.String())
	}
	if got := download.Body.String(); got != "attachment data" {
		t.Fatalf("downloaded content = %q, want attachment data", got)
	}
	if download.Header().Get("Content-Disposition") == "" {
		t.Fatal("attachment response has no download disposition")
	}
}

func TestStrictJSONAndInvalidClassificationAreRejected(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()
	unknownField := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader(`{"title":"note","content":"body","principal":"agent"}`), true)
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unknown JSON field status = %d, want 400", unknownField.Code)
	}
	secretClass := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader(`{"title":"secret","content":"value","classification":"secret"}`), true)
	if secretClass.Code != http.StatusBadRequest {
		t.Fatalf("secret classification status = %d, want 400", secretClass.Code)
	}
	badFolder := apiRequest(handler, http.MethodPost, "/api/v1/documents",
		strings.NewReader(`{"title":"escape","folder":"../outside","content":"body"}`), true)
	if badFolder.Code != http.StatusBadRequest {
		t.Fatalf("unsafe folder status = %d, want 400", badFolder.Code)
	}
	invalidTaskStatus := apiRequest(handler, http.MethodPost, "/api/v1/tasks",
		strings.NewReader(`{"title":"bad task","status":"root"}`), true)
	if invalidTaskStatus.Code != http.StatusBadRequest {
		t.Fatalf("invalid task status = %d, want 400", invalidTaskStatus.Code)
	}
}


func TestInteractionHistoryRequiresAuthenticationAndReturnsOnlyPolicyAllowedNonSecretEvents(t *testing.T) {
	service, db, keyring := newAPITestServer(t)
	ctx := context.Background()
	conversationID, err := db.EnsureConversation(ctx, storage.ConversationInput{
		ID: "conversation-history-private",
		Channel: "telegram",
		ExternalChatRef: "opaque-chat-reference-history",
		ExternalThreadRef: "opaque-thread-reference-history",
	})
	if err != nil {
		t.Fatalf("EnsureConversation() error = %v", err)
	}
	base := time.Now().UTC()
	events := []storage.InteractionInput{
		{
			ID: "history-api-normal", ConversationID: conversationID, TurnID: "private-turn-normal",
			EventType: "user_message", Actor: "user", Content: "A normal interaction; token=super-secret-value.",
			CreatedAt: base,
		},
		{
			ID: "history-api-sensitive", ConversationID: conversationID, TurnID: "private-turn-sensitive",
			EventType: "assistant_message", Actor: "assistant", Content: "Contact person@example.com about the private note.",
			Classification: "sensitive", CreatedAt: base.Add(time.Second),
		},
		{
			ID: "history-api-secret", ConversationID: conversationID, TurnID: "private-turn-secret",
			EventType: "user_message", Actor: "user", Content: "secret history payload must never be returned",
			Classification: "secret", CreatedAt: base.Add(2 * time.Second),
		},
	}
	for _, event := range events {
		if _, err := db.InsertInteractionEvent(ctx, event, keyring); err != nil {
			t.Fatalf("InsertInteractionEvent(%s) error = %v", event.ID, err)
		}
	}

	unauthorized := apiRequest(service.Handler(), http.MethodGet, "/api/v1/history", nil, false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated history status = %d, want 401", unauthorized.Code)
	}
	first := apiRequest(service.Handler(), http.MethodGet, "/api/v1/history?limit=1&offset=0", nil, true)
	if first.Code != http.StatusOK {
		t.Fatalf("first history page status = %d, body = %s", first.Code, first.Body.String())
	}
	var firstPage historyPageResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstPage); err != nil {
		t.Fatalf("decode first history page: %v", err)
	}
	if len(firstPage.Events) != 1 || len(firstPage.Events[0].ID) != 64 ||
		firstPage.Events[0].ID == "history-api-sensitive" ||
		firstPage.Events[0].Classification != "sensitive" ||
		!strings.Contains(firstPage.Events[0].Content, "person@example.com") || !firstPage.HasMore {
		t.Fatalf("unexpected first history page: %+v", firstPage)
	}
	second := apiRequest(service.Handler(), http.MethodGet, "/api/v1/history?limit=1&offset=1", nil, true)
	if second.Code != http.StatusOK {
		t.Fatalf("second history page status = %d, body = %s", second.Code, second.Body.String())
	}
	var secondPage historyPageResponse
	if err := json.Unmarshal(second.Body.Bytes(), &secondPage); err != nil {
		t.Fatalf("decode second history page: %v", err)
	}
	if len(secondPage.Events) != 1 || len(secondPage.Events[0].ID) != 64 ||
		secondPage.Events[0].ID == "history-api-normal" || secondPage.HasMore {
		t.Fatalf("unexpected second history page: %+v", secondPage)
	}

	all := apiRequest(service.Handler(), http.MethodGet, "/api/v1/history?limit=20", nil, true)
	if all.Code != http.StatusOK {
		t.Fatalf("all history status = %d, body = %s", all.Code, all.Body.String())
	}
	body := all.Body.String()
	if strings.Contains(body, "history-api-normal") || strings.Contains(body, "history-api-sensitive") {
		t.Fatalf("history response disclosed stored event identifiers: %s", body)
	}
	if strings.Contains(body, "super-secret-value") || !strings.Contains(body, "token=[REDACTED]") {
		t.Fatalf("history response did not redact credential-like text: %s", body)
	}
	if strings.Contains(body, "history-api-secret") ||
		strings.Contains(body, "secret history payload") ||
		strings.Contains(body, "conversation-history-private") ||
		strings.Contains(body, "private-turn-") ||
		strings.Contains(body, "opaque-chat-reference-history") ||
		strings.Contains(body, "opaque-thread-reference-history") {
		t.Fatalf("history response disclosed secret or conversation identifiers: %s", body)
	}
}

func TestInteractionHistoryHidesEventsWithExplicitReadDenial(t *testing.T) {
	service, db, keyring := newAPITestServer(t)
	ctx := context.Background()
	conversationID, err := db.EnsureConversation(ctx, storage.ConversationInput{
		ID: "conversation-history-denied", Channel: "telegram",
		ExternalChatRef: "opaque-chat-reference-denied",
	})
	if err != nil {
		t.Fatalf("EnsureConversation() error = %v", err)
	}
	eventID := "history-explicit-deny"
	if _, err := db.InsertInteractionEvent(ctx, storage.InteractionInput{
		ID: eventID, ConversationID: conversationID, TurnID: "private-turn-denied",
		EventType: "assistant_message", Actor: "assistant",
		Content: "This encrypted content must be hidden.",
		Classification: "sensitive", CreatedAt: time.Now().UTC(),
	}, keyring); err != nil {
		t.Fatalf("InsertInteractionEvent() error = %v", err)
	}
	digest := sha256.Sum256([]byte(eventID))
	resourceID := "r." + hex.EncodeToString(digest[:16])
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "deny-history-event", Principal: "admin", ResourceType: "interaction_event",
		ResourceID: resourceID, Classification: "sensitive", Action: "local_read",
		Effect: "deny", Priority: 100, ConditionsJSON: "{}",
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() error = %v", err)
	}
	response := apiRequest(service.Handler(), http.MethodGet, "/api/v1/history", nil, true)
	if response.Code != http.StatusOK {
		t.Fatalf("history read with explicit deny status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), eventID) || strings.Contains(response.Body.String(), "This encrypted content must be hidden.") {
		t.Fatalf("explicitly denied interaction event was returned: %s", response.Body.String())
	}
}
