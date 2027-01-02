package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/giovbon/pico_personal/internal/security"
)

// AttachmentRef exposes only the identifiers required to check read policy.
type AttachmentRef struct {
	ID, DocumentID, Classification string
}

func (db *DB) AttachmentRefs(ctx context.Context, documentID string, limit, offset int) ([]AttachmentRef, error) {
	if limit < 1 || limit > 201 || offset < 0 {
		return nil, errors.New("invalid attachment page")
	}
	query := `SELECT id,coalesce(document_id,''),classification FROM attachments WHERE classification IN ('normal','sensitive')`
	args := []any{}
	if documentID != "" {
		query += " AND document_id=?"
		args = append(args, documentID)
	}
	rows, err := db.sql.QueryContext(ctx, query+" ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refs []AttachmentRef
	for rows.Next() {
		var ref AttachmentRef
		if err := rows.Scan(&ref.ID, &ref.DocumentID, &ref.Classification); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

func (db *DB) AttachmentRef(ctx context.Context, id string) (AttachmentRef, error) {
	var ref AttachmentRef
	err := db.sql.QueryRowContext(ctx, "SELECT id,coalesce(document_id,''),classification FROM attachments WHERE id=?", id).Scan(&ref.ID, &ref.DocumentID, &ref.Classification)
	if errors.Is(err, sql.ErrNoRows) {
		return ref, ErrAttachmentNotFound
	}
	return ref, err
}

// Metadata never opens the blob. Recheck the authorized reference before decryption.
func (store *AttachmentStore) Metadata(ctx context.Context, ref AttachmentRef, keyring *security.Keyring) (AttachmentRecord, error) {
	r, encrypted, keyID, sealed, err := store.readAttachmentMetadata(ctx, ref.ID, keyring)
	if err != nil {
		return AttachmentRecord{}, err
	}
	if r.DocumentID != ref.DocumentID || r.Classification != ref.Classification {
		return AttachmentRecord{}, ErrAttachmentNotFound
	}
	if encrypted {
		if err := r.openMetadata(keyring, keyID.String, sealed); err != nil {
			return AttachmentRecord{}, err
		}
	}
	return r, nil
}

func (r *AttachmentRecord) openMetadata(keyring *security.Keyring, keyID string, sealed []byte) error {
	aad, err := security.AssociatedData("attachments", r.ID)
	if err != nil {
		return err
	}
	data, err := keyring.Decrypt(keyID, sealed, aad)
	if err != nil {
		return err
	}
	var payload sealedAttachmentMetadata
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}
	r.Folder = payload.Folder
	r.FileName, r.MediaType = payload.FileName, payload.MediaType
	return nil
}
