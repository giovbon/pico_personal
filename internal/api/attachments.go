package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func (s *Server) attachmentRead(ctx context.Context, ref storage.AttachmentRef) error {
	if ref.Classification == "secret" {
		return errPolicyDenied
	}
	if ref.DocumentID != "" {
		class, err := s.db.GetDocumentClassification(ctx, ref.DocumentID)
		if errors.Is(err, storage.ErrDocumentNotFound) || class == "secret" {
			return errPolicyDenied
		}
		if err != nil {
			return err
		}
		if err := s.authorize(ctx, policy.ActionLocalRead, "document", ref.DocumentID, class); err != nil {
			return err
		}
	}
	return s.authorize(ctx, policy.ActionLocalRead, "attachment", ref.ID, ref.Classification)
}

func (s *Server) listAttachments(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pageParameters(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	refs, err := s.db.AttachmentRefs(ctx, r.URL.Query().Get("document_id"), limit+1, offset)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	items := make([]attachmentResponse, 0, limit)
	for _, ref := range refs[:min(limit, len(refs))] {
		if err := s.attachmentRead(ctx, ref); err != nil {
			if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) {
				continue
			}
			writePolicyError(w, err)
			return
		}
		record, err := s.attachments.Metadata(ctx, ref, s.keyring)
		if errors.Is(err, storage.ErrAttachmentNotFound) {
			continue
		}
		if err != nil {
			writeStorageError(w, err)
			return
		}
		items = append(items, mapAttachment(record))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "has_more": len(refs) > limit})
}
