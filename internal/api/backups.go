package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

type backupOperations struct {
	mu      sync.Mutex
	pending map[string]backupPreview
}

type backupPreview struct {
	Ticket    string    `json:"ticket"`
	Operation string    `json:"operation"`
	Archive   string    `json:"archive,omitempty"`
	Checksum  string    `json:"checksum,omitempty"`
	Target    string    `json:"target"`
	Expires   time.Time `json:"expires_at"`
}

type backupReport struct {
	Name        string `json:"name"`
	Schema      int    `json:"schema_version"`
	Attachments int    `json:"attachments"`
	Bytes       int64  `json:"payload_bytes"`
}

func verificationReport(name string, v storage.SystemBackupVerification) backupReport {
	return backupReport{Name: name, Schema: v.SchemaVersion, Attachments: v.Attachments, Bytes: v.Bytes}
}

// Serialize expensive work and protect the bounded in-memory preview table.
// Keep time for a response after storage cancels a slow operation.
func (s *Server) backupHandler(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.backups.mu.TryLock() {
			writeError(w, http.StatusConflict, "backup operation already running")
			return
		}
		defer s.backups.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
		defer cancel()
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
		fn(w, r.WithContext(ctx))
	}
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "backup", "", "sensitive"); err != nil {
		writePolicyError(w, err)
		return
	}
	items, err := s.attachments.ListBackups()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "backup directory unavailable")
		return
	}
	visible := make([]storage.BackupEntry, 0, len(items))
	for _, item := range items {
		if err := s.authorize(r.Context(), policy.ActionLocalRead, "backup", item.Name, "sensitive"); err != nil {
			if err == errApprovalRequired || err == errPolicyDenied {
				continue
			}
			writePolicyError(w, err)
			return
		}
		visible = append(visible, item)
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) verifyBackup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("id")
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "backup", name, "sensitive"); err != nil {
		writePolicyError(w, err)
		return
	}
	v, err := s.attachments.VerifyManagedBackup(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "backup unavailable or invalid")
		return
	}
	writeJSON(w, http.StatusOK, verificationReport(name, v))
}

func (s *Server) previewBackup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Operation string `json:"operation"`
		Archive   string `json:"archive"`
	}
	if err := decodeJSON(w, r, &input); err != nil ||
		!(input.Operation == "create" && input.Archive == "" || input.Operation == "restore" && input.Archive != "") {
		writeError(w, http.StatusBadRequest, "expected create or restore with an archive")
		return
	}
	ctx := r.Context()
	if err := s.authorize(ctx, policy.ActionLocalRead, "backup", input.Archive, "sensitive"); err != nil {
		writePolicyError(w, err)
		return
	}
	ticket, err := newID("op_")
	if err != nil {
		writeStorageError(w, err)
		return
	}
	id, err := newID("")
	if err != nil {
		writeStorageError(w, err)
		return
	}
	preview := backupPreview{Ticket: ticket, Operation: input.Operation, Target: "backup-" + id + ".zip"}
	if input.Operation == "restore" {
		preview.Archive = input.Archive
		preview.Target = "recovery-" + id
		preview.Checksum, err = s.attachments.BackupDigest(ctx, input.Archive, io.Discard)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "backup unavailable")
			return
		}
	}
	now := time.Now().UTC()
	preview.Expires = now.Add(2 * time.Minute)
	if s.backups.pending == nil {
		s.backups.pending = make(map[string]backupPreview)
	}
	for key, p := range s.backups.pending {
		if !now.Before(p.Expires) {
			delete(s.backups.pending, key)
		}
	}
	if len(s.backups.pending) >= 16 {
		writeError(w, http.StatusTooManyRequests, "too many pending operations")
		return
	}
	s.backups.pending[ticket] = preview
	writeJSON(w, http.StatusOK, preview)
}

// A user confirmation is bound to one server-generated destination, source
// digest and action. A preview alone never creates a grant or writes a ZIP.
func (s *Server) approveBackup(ctx context.Context, p backupPreview) error {
	if err := s.authorize(ctx, policy.ActionLocalRead, "backup", p.Archive, "sensitive"); err != nil {
		return err
	}
	if err := s.authorize(ctx, policy.ActionLocalWrite, "backup", p.Archive, "sensitive"); err != nil {
		return err
	}
	source := p.Archive
	if source == "" {
		source = "collection"
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req := policy.Request{Principal: policy.PrincipalAdmin, ResourceType: "backup", ResourceID: policy.ResourceRef(source),
		Classification: "sensitive", Action: policy.ActionExport, Destination: "local_backup",
		Purpose: "backup_" + p.Operation, OperationDigest: policy.ComputeOperationDigest(body)}
	decision, err := s.policy.Evaluate(ctx, req)
	if err != nil {
		return err
	}
	if decision.Allowed {
		return nil
	}
	if !decision.RequiresApproval {
		return errPolicyDenied
	}
	scope := policy.GrantScope{ResourceType: req.ResourceType, ResourceID: req.ResourceID, Action: req.Action,
		Classification: req.Classification, Destination: req.Destination, Purpose: req.Purpose}
	grant, err := s.policy.IssueGrant(ctx, policy.GrantRequest{Principal: req.Principal, IssuedBy: policy.PrincipalAdmin,
		Scope: scope, TTL: time.Minute, OperationDigest: req.OperationDigest})
	if err != nil {
		return err
	}
	decision, err = s.policy.Evaluate(ctx, req)
	if err != nil || !decision.Allowed || decision.GrantID != grant {
		_, _ = s.policy.RevokeGrant(context.WithoutCancel(ctx), policy.PrincipalAdmin, grant)
		if err != nil {
			return err
		}
		return errPolicyDenied
	}
	return nil
}

func (s *Server) confirmBackup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Ticket  string `json:"ticket"`
		Approve *bool  `json:"approve"`
	}
	if err := decodeJSON(w, r, &input); err != nil || input.Approve == nil || input.Ticket == "" {
		writeError(w, http.StatusBadRequest, "ticket and owner decision required")
		return
	}
	p, ok := s.backups.pending[input.Ticket]
	delete(s.backups.pending, input.Ticket)
	if !ok || !time.Now().Before(p.Expires) {
		writeError(w, http.StatusGone, "confirmation expired or already used")
		return
	}
	if !*input.Approve {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ctx := r.Context()
	if err := s.approveBackup(ctx, p); err != nil {
		writePolicyError(w, err)
		return
	}
	if p.Operation == "create" {
		v, err := s.attachments.CreateManagedBackup(ctx, p.Target)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not create and verify backup")
			return
		}
		writeJSON(w, http.StatusCreated, verificationReport(p.Target, v))
		return
	}
	restored, err := s.attachments.RestoreManagedBackup(ctx, p.Archive, p.Checksum, p.Target)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "restore failed or source changed")
		return
	}
	writeJSON(w, http.StatusCreated, backupReport{Name: p.Target, Schema: restored.SchemaVersion, Attachments: restored.Attachments, Bytes: restored.Bytes})
}
