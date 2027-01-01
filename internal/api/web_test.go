package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestWebConsoleIsPublicButAPIStillRequiresBearerToken(t *testing.T) {
	service, _, _ := newAPITestServer(t)
	handler := service.Handler()

	page := apiRequest(handler, http.MethodGet, "/", nil, false)
	if page.Code != http.StatusOK {
		t.Fatalf("web console status = %d, body = %s", page.Code, page.Body.String())
	}
	if !strings.Contains(page.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("web console content type = %q, want HTML", page.Header().Get("Content-Type"))
	}
	if !strings.Contains(page.Body.String(), "PicoPersonal") {
		t.Fatalf("web console document did not contain application title: %s", page.Body.String())
	}
	if !strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("web console CSP is missing self-only script policy: %q", page.Header().Get("Content-Security-Policy"))
	}

	unauthorized := apiRequest(handler, http.MethodGet, "/api/v1/health", nil, false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d, want 401", unauthorized.Code)
	}
	authorized := apiRequest(handler, http.MethodGet, "/api/v1/health", nil, true)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authenticated API status = %d, body = %s", authorized.Code, authorized.Body.String())
	}
}
