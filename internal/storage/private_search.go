package storage

import "context"

// Pages contain identifiers only. The API checks policy before loading each payload.
type PrivateRef struct{ Kind, ID, Parent string }

func (db *DB) PrivateRefs(ctx context.Context, offset int) ([]PrivateRef, bool, error) {
	const size = 50
	rows, err := db.sql.QueryContext(ctx, `
 SELECT kind,id,parent FROM (
 SELECT 'document' kind,id,'' parent,created_at FROM documents WHERE classification='sensitive' AND deleted_at IS NULL
 UNION ALL SELECT 'task',id,'',created_at FROM tasks WHERE classification='sensitive' AND status!='archived'
 UNION ALL SELECT 'memory',id,'',created_at FROM memories WHERE classification='sensitive' AND state IN ('confirmed','pending')
 UNION ALL SELECT 'attachment',id,coalesce(document_id,''),created_at FROM attachments WHERE classification='sensitive'
 UNION ALL SELECT 'interaction_event',id,'',created_at FROM interaction_events WHERE classification='sensitive'
 ) ORDER BY created_at DESC,kind,id LIMIT ? OFFSET ?`, size+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var refs []PrivateRef
	for rows.Next() {
		var ref PrivateRef
		if err := rows.Scan(&ref.Kind, &ref.ID, &ref.Parent); err != nil {
			return nil, false, err
		}
		refs = append(refs, ref)
	}
	return refs[:min(size, len(refs))], len(refs) > size, rows.Err()
}
