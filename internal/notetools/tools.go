// Package notetools implements the read-only tools.yaml adapters over SQLite.
package notetools

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const maxOutput = 16 * 1024

var unavailable = errors.New("nota indisponível ou sem permissão")
var invalid = errors.New("parâmetros inválidos")

type options struct {
	tool, base, kind, query, filename string
	lines, around                     int
	filesOnly                         bool
	pattern                           *regexp.Regexp
}

func parse(tool string, env func(string) string) (options, error) {
	o := options{tool: tool}
	arg := func(name string) string { return env("ARG_" + name) }
	number := func(name string, def, low, high int) int {
		if arg(name) == "" {
			return def
		}
		n, e := strconv.Atoi(arg(name))
		if e != nil || n < low || n > high {
			return -1
		}
		return n
	}
	switch tool {
	case "current_datetime":
		return o, nil
	case "read_note":
		o.filename = strings.TrimPrefix(arg("PATH"), "/")
		o.lines = number("MAX_LINES", 150, 1, 2000)
		if !valid(o.filename) || o.lines < 0 {
			return o, invalid
		}
		return o, nil
	case "find_file":
		o.kind = arg("TYPE")
		if o.kind == "" {
			o.kind = "any"
		}
		if o.kind != "any" && o.kind != "file" && o.kind != "dir" {
			return o, invalid
		}
		o.query = strings.ToLower(arg("QUERY"))
	case "search_content":
		text := arg("TEXT")
		o.around = number("CONTEXT", 0, 0, 3)
		if text == "" || len(text) > 1024 || o.around < 0 {
			return o, invalid
		}
		for _, key := range []string{"REGEX", "FILES_ONLY"} {
			switch arg(key) {
			case "", "true", "false":
			default:
				return o, invalid
			}
		}
		o.filesOnly = arg("FILES_ONLY") == "true"
		if arg("REGEX") != "true" {
			text = regexp.QuoteMeta(text)
		}
		var err error
		o.pattern, err = regexp.Compile("(?i)" + text)
		if err != nil {
			return o, invalid
		}
	default:
		return o, invalid
	}
	o.base = strings.Trim(arg("BASE_DIR"), "/")
	if o.base != "" && !valid(o.base) {
		return o, invalid
	}
	return o, nil
}

func valid(p string) bool {
	return p != "." && fs.ValidPath(p) && !strings.ContainsAny(p, "\\\x00\r\n")
}

func virtualPath(d storage.DocumentRecord) string {
	if !valid(d.Title) || strings.Contains(d.Title, "/") {
		return ""
	}
	folder := strings.Trim(d.Folder, "/")
	if folder != "" && !valid(folder) {
		return ""
	}
	name := d.Title
	if !strings.HasSuffix(strings.ToLower(name), ".md") {
		name += ".md"
	}
	return path.Join(folder, name)
}

func safe(s string) bool {
	result := security.SanitizeText(s)
	return !result.SecretRedacted && !result.Sensitive
}

func allowed(ctx context.Context, e *policy.Engine, tool, id string) (bool, error) {
	req := policy.Request{Principal: policy.PrincipalAgent, Classification: "normal", Tool: tool, ResourceType: "tool", ResourceID: tool, Action: policy.ActionToolExecute, Destination: "tool_runtime", Purpose: "tool_execution"}
	if id == "" {
		d, err := e.Evaluate(ctx, req)
		return d.Allowed, err
	}
	req.ResourceType = "document"
	req.ResourceID = policy.ResourceRef(id)
	req.Action = policy.ActionLocalRead
	req.Destination = "agent"
	d, err := e.Evaluate(ctx, req)
	if err != nil || !d.Allowed {
		return false, err
	}
	req.Action = policy.ActionExternalModelDisclosure
	req.Destination = "external_model"
	d, err = e.Evaluate(ctx, req)
	return d.Allowed, err
}

func Run(ctx context.Context, db *storage.DB, tool string, env func(string) string) (string, error) {
	o, err := parse(tool, env)
	if err != nil {
		return "", err
	}
	e, err := policy.NewEngine(db)
	if err != nil {
		return "", err
	}
	if ok, err := allowed(ctx, e, tool, ""); err != nil || !ok {
		return "", unavailable
	}
	if tool == "current_datetime" {
		loc, err := time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			return "", err
		}
		return time.Now().In(loc).Format("2006-01-02 15:04 (Monday)"), nil
	}
	var out strings.Builder
	seen := map[string]bool{}
	count := 0
	after := ""
	for {
		page, next, err := db.AgentDocumentPage(ctx, after, o.pattern)
		if err != nil {
			return "", err
		}
		if next == after {
			break
		}
		after = next
		for _, d := range page {
			name := virtualPath(d)
			if name == "" || !safe(name) || (o.base != "" && !strings.HasPrefix(name, o.base+"/")) {
				continue
			}
			var items []string
			switch tool {
			case "read_note":
				if name != o.filename {
					continue
				}
			case "find_file":
				items = o.names(name, seen)
				if len(items) == 0 {
					continue
				}
			case "search_content":
				if excluded(name) {
					continue
				}
			}
			ok, err := allowed(ctx, e, tool, d.ID)
			if err != nil {
				return "", err
			}
			if !ok {
				continue
			}
			if tool != "find_file" {
				body, err := db.AgentDocumentBody(ctx, d)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					return "", err
				}
				if !safe(body) {
					continue
				}
				if tool == "read_note" {
					if count != 0 {
						return "", errors.New("caminho ambíguo entre notas permitidas")
					}
					items = []string{firstLines(body, o.lines)}
				} else {
					items = o.matches(name, body)
				}
			}
			for _, item := range items {
				if count >= 25 {
					return out.String() + "\n[resultado truncado]", nil
				}
				if tool == "read_note" && len(item) > maxOutput {
					item = bounded(item, maxOutput) + "\n[leitura truncada]"
				}
				if tool != "read_note" && out.Len()+len(item)+1 > maxOutput {
					return out.String() + "\n" + bounded(item, maxOutput-out.Len()) + "\n[resultado truncado]", nil
				}
				if tool == "find_file" {
					seen[item] = true
				}
				if count > 0 {
					out.WriteByte('\n')
				}
				out.WriteString(item)
				count++
			}
		}
	}
	if count == 0 {
		if tool == "read_note" {
			return "", unavailable
		}
		return "Nenhum resultado.", nil
	}
	return out.String(), nil
}

func bounded(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func firstLines(body string, limit int) string {
	pos := 0
	for i := 0; i < limit; i++ {
		n := strings.IndexByte(body[pos:], '\n')
		if n < 0 {
			return body
		}
		pos += n + 1
	}
	if pos == len(body) {
		return body
	}
	return body[:pos] + "[leitura truncada]"
}

func (o options) names(name string, seen map[string]bool) []string {
	var items []string
	if o.kind != "dir" && !seen[name] && strings.Contains(strings.ToLower(path.Base(name)), o.query) {
		items = append(items, name)
	}
	if o.kind != "file" {
		dir := o.base
		parts := strings.Split(strings.TrimPrefix(name, o.base+"/"), "/")
		for i, part := range parts[:len(parts)-1] {
			if o.query == "" && i >= 3 {
				break
			}
			dir = path.Join(dir, part)
			if !seen[dir+"/"] && strings.Contains(strings.ToLower(part), o.query) {
				items = append(items, dir+"/")
			}
		}
	}
	return items
}

func excluded(name string) bool {
	for _, p := range strings.Split(name, "/") {
		switch strings.ToLower(p) {
		case "assets", ".trash", "node_modules":
			return true
		}
	}
	return false
}

func (o options) matches(name, body string) []string {
	lines := strings.Split(body, "\n")
	var items []string
	last := -1
	for i, line := range lines {
		if !o.pattern.MatchString(line) {
			continue
		}
		if o.filesOnly {
			return []string{name}
		}
		for j := max(last+1, i-o.around); j <= min(len(lines)-1, i+o.around); j++ {
			items = append(items, fmt.Sprintf("%s:%d: %s", name, j+1, bounded(lines[j], maxOutput+4)))
			last = j
			if len(items) > 25 {
				return items
			}
		}
	}
	return items
}
