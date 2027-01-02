package api

import (
	"net/http"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

type modelInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Dimensions int    `json:"dimensions"`
}

type systemResponse struct {
	Models          []modelInfo             `json:"models"`
	Settings        storage.ConsoleSettings `json:"settings"`
	Schema          int                     `json:"schema_version"`
	Migrations      int                     `json:"applied_migrations"`
	DatabaseBytes   int64                   `json:"database_bytes"`
	ModelID         string                  `json:"model_id,omitempty"`
	ModelDimensions int                     `json:"model_dimensions"`
}

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	for _, resource := range []string{"settings", "database"} {
		if err := s.authorize(ctx, policy.ActionLocalRead, resource, "", "normal"); err != nil {
			writePolicyError(w, err)
			return
		}
	}
	settings, err := s.db.ConsoleSettings(ctx)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	status, err := s.db.Status(ctx)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	size, err := s.db.DatabaseBytes(ctx)
	if err != nil {
		writeStorageError(w, err)
		return
	}
	response := systemResponse{Settings: settings, Schema: status.CurrentVersion, Migrations: status.AppliedMigrations, DatabaseBytes: size}
	response.Models = make([]modelInfo, 0, len(s.models))
	for _, model := range s.models {
		response.Models = append(response.Models, modelInfo{ID: model.ID(), Name: model.Label(), Dimensions: model.Dimensions()})
	}
	// Keep the primary model fields for older clients.
	if len(s.models) > 0 {
		response.ModelID = s.models[0].ID()
		response.ModelDimensions = s.models[0].Dimensions()
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Limit  int   `json:"search_limit"`
		Hybrid *bool `json:"hybrid_search"`
	}
	if err := decodeJSON(w, r, &input); err != nil || input.Hybrid == nil || input.Limit < 1 || input.Limit > 100 {
		writeError(w, http.StatusBadRequest, "expected search_limit from 1 to 100 and hybrid_search")
		return
	}
	if err := s.authorize(r.Context(), policy.ActionLocalWrite, "settings", "", "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	settings := storage.ConsoleSettings{SearchLimit: input.Limit, HybridSearch: *input.Hybrid}
	if err := s.db.SetConsoleSettings(r.Context(), settings); err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) checkDatabase(w http.ResponseWriter, r *http.Request) {
	if err := s.authorize(r.Context(), policy.ActionLocalRead, "database", "", "normal"); err != nil {
		writePolicyError(w, err)
		return
	}
	ok, err := s.db.CheckIntegrity(r.Context())
	if err != nil {
		writeStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": ok})
}
