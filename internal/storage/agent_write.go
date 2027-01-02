package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrAgentConflict = errors.New("document unavailable, ambiguous or changed")

// Use the same virtual path as the Markdown tools, including titles already ending in .md.
const agentPathSQL = `CASE WHEN trim(coalesce(folder,''),'/')='' THEN '' ELSE trim(folder,'/')||'/' END ||
 CASE WHEN lower(substr(title,-3))='.md' THEN title ELSE title||'.md' END`

type AgentNote struct {
	ID, Path, Revision string
}

func resolveAgentNote(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, name string) (AgentNote, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,updated_at,agent_access FROM documents WHERE deleted_at IS NULL AND classification='normal' AND `+agentPathSQL+`=? LIMIT 2`, name)
	if err != nil {
		return AgentNote{}, err
	}
	defer rows.Close()
	var n AgentNote
	n.Path = name
	for rows.Next() {
		if n.ID != "" {
			return AgentNote{}, ErrAgentConflict
		}
		var access string
		if err := rows.Scan(&n.ID, &n.Revision, &access); err != nil {
			return AgentNote{}, err
		}
		if access != "allow" {
			return AgentNote{}, ErrAgentConflict
		}
	}
	return n, rows.Err()
}

func (db *DB) ResolveAgentNote(ctx context.Context, name string) (AgentNote, error) {
	return resolveAgentNote(ctx, db.sql, name)
}

// ChangeAgentNote checks both names and the exact approved revision in one transaction.
// No database transaction is held while waiting for a human decision.
func (db *DB) ChangeAgentNote(ctx context.Context, old AgentNote, dest string, input DocumentInput, remove bool) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if old.ID != "" {
		current, err := resolveAgentNote(ctx, tx, old.Path)
		if err != nil || old != current {
			return ErrAgentConflict
		}
	}
	if !remove && dest != old.Path {
		other, err := resolveAgentNote(ctx, tx, dest)
		if err != nil || other.ID != "" {
			return ErrAgentConflict
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(input.Content)))
	switch {
	case remove && old.ID != "":
		_, err = tx.ExecContext(ctx, "UPDATE documents SET deleted_at=?,updated_at=? WHERE id=?", now, now, old.ID)
	case remove || input.ID == "" || input.Title == "" || dest == "":
		return ErrAgentConflict
	case old.ID == input.ID:
		_, err = tx.ExecContext(ctx, `UPDATE documents SET title=?,folder=?,content=?,content_hash=?,updated_at=? WHERE id=?`, input.Title, input.Folder, input.Content, hash, now, input.ID)
	default:
		_, err = tx.ExecContext(ctx, `INSERT INTO documents(id,title,folder,content,content_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, input.ID, input.Title, input.Folder, input.Content, hash, now, now)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
