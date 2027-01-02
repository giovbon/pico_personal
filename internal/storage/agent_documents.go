package storage

import (
	"context"
	"regexp"
	"strings"
)

// AgentDocumentPage returns virtual path components only. Close the cursor
// before policy checks, which append audit records on the same connection.
func (db *DB) AgentDocumentPage(ctx context.Context, after string, pattern *regexp.Regexp) ([]DocumentRecord, string, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT id,title,coalesce(folder,''), CASE WHEN ? THEN coalesce(content,'') ELSE '' END FROM documents
 WHERE id>? AND classification='normal' AND agent_access='allow' AND deleted_at IS NULL
 ORDER BY id LIMIT 128`, pattern != nil, after)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var page []DocumentRecord
	for rows.Next() {
		var d DocumentRecord
		var content string
		if err := rows.Scan(&d.ID, &d.Title, &d.Folder, &content); err != nil {
			return nil, "", err
		}
		after = d.ID
		// Filter locally so non-matches do not generate two policy audit writes each.
		if pattern != nil {
			found := false
			for line := range strings.SplitSeq(content, "\n") {
				if pattern.MatchString(line) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		page = append(page, d)
	}
	return page, after, rows.Err()
}

// Recheck eligibility and path in the query that reads the body.
func (db *DB) AgentDocumentBody(ctx context.Context, d DocumentRecord) (string, error) {
	var body string
	err := db.sql.QueryRowContext(ctx, `SELECT coalesce(content,'') FROM documents
 WHERE id=? AND title=? AND coalesce(folder,'')=? AND deleted_at IS NULL
 AND classification='normal' AND agent_access='allow'`, d.ID, d.Title, d.Folder).Scan(&body)
	return body, err
}
