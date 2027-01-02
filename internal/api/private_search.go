package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

type privateHit struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

func (s *Server) privateText(ctx context.Context, ref storage.PrivateRef) (string, error) {
	if ref.Kind == "attachment" {
		a := storage.AttachmentRef{ID: ref.ID, DocumentID: ref.Parent, Classification: "sensitive"}
		if err := s.attachmentRead(ctx, a); err != nil {
			return "", err
		}
		rec, err := s.attachments.Metadata(ctx, a, s.keyring)
		return rec.Folder + " " + rec.FileName + " " + rec.MediaType, err
	}
	if err := s.authorize(ctx, policy.ActionLocalRead, ref.Kind, ref.ID, "sensitive"); err != nil {
		return "", err
	}
	switch ref.Kind {
	case "document":
		d, err := s.db.GetDocument(ctx, ref.ID, s.keyring)
		if err != nil || d.Classification != "sensitive" {
			return "", err
		}
		return d.Folder + " " + d.Title + "\n" + d.Content, nil
	case "task":
		d, err := s.db.GetTask(ctx, ref.ID, s.keyring)
		if err != nil || d.Classification != "sensitive" || d.Status == "archived" {
			return "", err
		}
		return d.Title + "\n" + d.Details, nil
	case "memory":
		d, err := s.db.GetMemory(ctx, ref.ID, s.keyring)
		if err != nil || d.Classification != "sensitive" || (d.State != "confirmed" && d.State != "pending") {
			return "", err
		}
		return d.Topic + "\n" + d.Content, nil
	case "interaction_event":
		d, err := s.db.GetInteractionEvent(ctx, ref.ID, s.keyring)
		if err != nil || d.Classification != "sensitive" {
			return "", err
		}
		return d.Content, nil
	}
	return "", errPolicyDenied
}

func (s *Server) privateSearch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Query  string `json:"query"`
		Offset int    `json:"offset"`
	}
	if decodeJSON(w, r, &in) != nil || strings.TrimSpace(in.Query) == "" || len(in.Query) > 256 || in.Offset < 0 || in.Offset > 1000000 {
		writeError(w, 400, "invalid query or offset")
		return
	}
	ctx := r.Context()
	if err := s.authorize(ctx, policy.ActionLocalRead, "search", "", "sensitive"); err != nil {
		writePolicyError(w, err)
		return
	}
	refs, more, err := s.db.PrivateRefs(ctx, in.Offset)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(strings.TrimSpace(in.Query)))
	hits := []privateHit{}
	for _, ref := range refs {
		text, err := s.privateText(ctx, ref)
		if errors.Is(err, errPolicyDenied) || errors.Is(err, errApprovalRequired) || errors.Is(err, storage.ErrDocumentNotFound) || errors.Is(err, storage.ErrAttachmentNotFound) {
			continue
		}
		if err != nil {
			writeError(w, 500, "private search unavailable")
			return
		}
		text = security.SanitizeText(text).Text
		ix := re.FindStringIndex(text)
		if ix == nil {
			continue
		}
		lo, hi := max(0, ix[0]-100), min(len(text), ix[1]+180)
		for lo > 0 && !utf8.RuneStart(text[lo]) {
			lo--
		}
		for hi < len(text) && !utf8.RuneStart(text[hi]) {
			hi++
		}
		hits = append(hits, privateHit{ref.Kind, strings.TrimSpace(text[lo:hi])})
	}
	writeJSON(w, 200, map[string]any{"items": hits, "has_more": more, "offset": in.Offset + len(refs)})
}
