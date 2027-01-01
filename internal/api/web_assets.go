package api

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed web/dist/*
var webAssets embed.FS

func embeddedWebHandler() http.Handler {
	staticFiles, err := fs.Sub(webAssets, "web/dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "web console is unavailable", http.StatusServiceUnavailable)
		})
	}
	return http.FileServer(http.FS(staticFiles))
}
