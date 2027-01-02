package notetools

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func route(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".pdf":
		return "Pdfs"
	case ".epub":
		return "Epubs"
	case ".jpeg", ".jpg", ".webp", ".png", ".gif", ".avif":
		return "Image"
	}
	return "Assets"
}
func (w *writer) files(ctx context.Context, dir, storageDir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) == "/" {
		return "", invalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	paths := strings.Split(strings.TrimSpace(w.args["files"]), "\n")
	if len(paths) > 10 {
		return "", invalid
	}
	var names []string
	if raw := w.args["original_names"]; raw != "" {
		names = strings.Split(strings.TrimSpace(raw), "\n")
		if len(names) != len(paths) {
			return "", invalid
		}
	}
	var batch []storage.AttachmentInput
	var manifest []string
	remaining := int64(25 << 20)
	for i, src := range paths {
		src = strings.TrimSpace(src)
		if filepath.IsAbs(src) {
			src, err = filepath.Rel(dir, src)
			if err != nil {
				return "", err
			}
		}
		if !valid(src) || !filepath.IsLocal(src) {
			return "", invalid
		}
		info, err := root.Lstat(src)
		if err != nil || !info.Mode().IsRegular() || info.Size() > remaining {
			return "", invalid
		}
		file, err := root.Open(src)
		if err != nil {
			return "", err
		}
		current, err := file.Stat()
		if err != nil || !os.SameFile(info, current) {
			file.Close()
			return "", invalid
		}
		data, err := io.ReadAll(io.LimitReader(file, remaining+1))
		file.Close()
		if err != nil || int64(len(data)) > remaining {
			return "", invalid
		}
		remaining -= int64(len(data))
		name := path.Base(src)
		if names != nil {
			name = path.Base(strings.ReplaceAll(strings.TrimSpace(names[i]), "\\", "/"))
		}
		folder := w.args["folder"]
		if folder == "" {
			folder = route(name)
		}
		if !valid(name) || !valid(folder) {
			return "", invalid
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		id, err := w.ring.Token("import-attachment", folder+"\x00"+sum)
		if err != nil {
			return "", err
		}
		manifest = append(manifest, fmt.Sprintf("%s/%s (%d bytes, SHA256 %s)", folder, name, len(data), sum))
		batch = append(batch, storage.AttachmentInput{ID: "att_" + id, Folder: folder, FileName: name, Content: data, MediaType: http.DetectContentType(data)})
	}
	w.args["manifest"] = strings.Join(manifest, "\n")
	if err := w.authorize(ctx, "attachment", "collection", policy.ActionToolWrite, "sensitive"); err != nil {
		return "", err
	}
	store, err := storage.NewAttachmentStore(w.db, storageDir)
	if err != nil {
		return "", err
	}
	n, err := store.ImportAgentFiles(ctx, batch, w.ring)
	return fmt.Sprintf("Anexos importados: %d. Duplicados: %d.", n, len(batch)-n), err
}
