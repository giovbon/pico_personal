package storage

import (
	"context"
	"os"

	"github.com/giovbon/pico_personal/internal/security"
)

// ImportAgentFiles keeps batch metadata atomic and cleans up unpublished blobs.
func (store *AttachmentStore) ImportAgentFiles(ctx context.Context, files []AttachmentInput, ring *security.Keyring) (int, error) {
	tx, err := store.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var created []string
	committed := false
	defer func() {
		if !committed {
			for _, name := range created {
				_ = os.Remove(name)
			}
		}
	}()
	for _, in := range files {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM attachments WHERE id=?)", in.ID).Scan(&exists); err != nil {
			return 0, err
		}
		if exists {
			continue
		}
		in.Classification = "sensitive"
		in.AgentAccess = "approval"
		r, err := store.save(ctx, in, ring, tx)
		if err != nil {
			return 0, err
		}
		name, err := store.storagePath(r.StorageKey)
		if err != nil {
			return 0, err
		}
		created = append(created, name)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	committed = true
	return len(created), nil
}
