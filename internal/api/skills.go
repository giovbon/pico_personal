package api

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"gopkg.in/yaml.v3"
)

var skillName = regexp.MustCompile("^[a-zA-Z0-9]+(-[a-zA-Z0-9]+)*$")

const maxSkill = 64 << 10

type skill struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Content  string `json:"content,omitempty"`
	Revision string `json:"revision"`
}
type skillDirectory struct {
	path string
	mu   sync.Mutex
}

func skillFilename(enabled bool) string {
	if enabled {
		return "SKILL.md"
	}
	return "SKILL.md.disabled"
}
func skillRead(root *os.Root, name string) (skill, error) {
	var result skill
	info, err := root.Lstat(name)
	if err != nil {
		return result, err
	}
	if !info.IsDir() {
		return result, os.ErrInvalid
	}
	for _, enabled := range []bool{true, false} {
		file := name + "/" + skillFilename(enabled)
		info, err := root.Lstat(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || result.Name != "" || !info.Mode().IsRegular() || info.Size() > maxSkill {
			return skill{}, os.ErrInvalid
		}
		f, err := root.Open(file)
		if err != nil {
			return skill{}, err
		}
		current, err := f.Stat()
		if err != nil || !os.SameFile(info, current) {
			f.Close()
			return skill{}, os.ErrInvalid
		}
		data, err := io.ReadAll(io.LimitReader(f, maxSkill+1))
		f.Close()
		if err != nil || len(data) > maxSkill {
			return skill{}, os.ErrInvalid
		}
		if _, bad := security.RedactSecrets(string(data)); bad {
			return skill{}, os.ErrPermission
		}
		result = skill{name, enabled, string(data), fmt.Sprintf("%t-%x", enabled, sha256.Sum256(data))}
	}
	if result.Name == "" {
		return result, os.ErrNotExist
	}
	return result, nil
}
func validSkill(in skill) bool {
	if len(in.Content) > maxSkill {
		return false
	}
	if _, bad := security.RedactSecrets(in.Content); bad {
		return false
	}
	body, ok := strings.CutPrefix(strings.ReplaceAll(in.Content, "\r\n", "\n"), "---\n")
	if !ok {
		return false
	}
	header, body, ok := strings.Cut(body, "\n---\n")
	var meta struct{ Name, Description string }
	return ok && yaml.Unmarshal([]byte(header), &meta) == nil && meta.Name == in.Name && strings.TrimSpace(meta.Description) != "" && len(meta.Description) <= 1024 && strings.TrimSpace(body) != ""
}
func (s *Server) skillsHandler(w http.ResponseWriter, r *http.Request) {
	dir := &s.skills
	if dir.path == "" {
		writeError(w, 503, "configure PICO_PERSONAL_SKILLS_DIR")
		return
	}
	name := r.PathValue("name")
	if name != "" && (!skillName.MatchString(name) || len(name) > 64) {
		writeError(w, 400, "invalid skill name")
		return
	}
	ctx := r.Context()
	if err := s.authorize(ctx, policy.ActionLocalRead, "skill", name, "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	dir.mu.Lock()
	defer dir.mu.Unlock()
	root, err := os.OpenRoot(dir.path)
	if err != nil {
		writeError(w, 503, "skills directory unavailable")
		return
	}
	defer root.Close()
	if name == "" {
		entries, err := os.ReadDir(dir.path)
		if err != nil {
			writeError(w, 500, "cannot list skills")
			return
		}
		items := []skill{}
		for _, e := range entries {
			if !e.IsDir() || !skillName.MatchString(e.Name()) || len(e.Name()) > 64 {
				continue
			}
			if err := s.authorize(ctx, policy.ActionLocalRead, "skill", e.Name(), "normal"); err != nil {
				continue
			}
			item, err := skillRead(root, e.Name())
			if err == nil {
				item.Content = ""
				items = append(items, item)
			}
		}
		writeJSON(w, 200, items)
		return
	}
	old, err := skillRead(root, name)
	if r.Method == "GET" {
		if err != nil {
			writeError(w, 404, "skill unavailable")
			return
		}
		writeJSON(w, 200, old)
		return
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, 409, "unsafe or ambiguous skill")
		return
	}
	if err := s.authorize(ctx, policy.ActionLocalWrite, "skill", name, "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	var in skill
	if decodeJSON(w, r, &in) != nil || in.Name != name || !validSkill(in) {
		writeError(w, 400, "invalid SKILL.md")
		return
	}
	if in.Revision != old.Revision {
		writeError(w, 409, "skill changed")
		return
	}
	if old.Name == "" {
		if err := root.Mkdir(name, 0700); err != nil {
			writeError(w, 409, "directory already exists")
			return
		}
	}
	sub, err := root.OpenRoot(name)
	if err != nil {
		writeError(w, 409, "cannot open skill")
		return
	}
	defer sub.Close()
	target := skillFilename(in.Enabled)
	if old.Name != "" && old.Enabled != in.Enabled {
		if in.Content != old.Content {
			writeError(w, 409, "save changes before toggling")
			return
		}
		err = sub.Rename(skillFilename(old.Enabled), target)
	} else {
		tmp := fmt.Sprintf(".skill-%x.tmp", sha256.Sum256([]byte(in.Content)))
		var f *os.File
		f, err = sub.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			defer sub.Remove(tmp)
			_, err = f.WriteString(in.Content)
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err == nil {
				err = sub.Rename(tmp, target)
			}
		}
	}
	if err != nil {
		writeError(w, 500, "cannot save skill")
		return
	}
	saved, err := skillRead(root, name)
	if err != nil {
		writeError(w, 500, "cannot verify skill")
		return
	}
	writeJSON(w, 200, saved)
}
func (s *Server) SetSkillsDirectory(dir string) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) == "/" {
		return os.ErrInvalid
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return os.ErrInvalid
	}
	s.skills.path = dir
	return nil
}
