package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/storage"
)

func TestAuditEndpointIsAuthenticatedFilteredAndRedacted(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	handler := service.Handler()
	base := time.Now().UTC().Add(-2 * time.Minute)

	entries := []storage.AuditEntry{
		{
			ID: "audit-normal-deny", Principal: "admin", Action: "local_write",
			ResourceType: "document", ResourceID: "doc-123", Decision: "deny",
			Reason: "Local write denied by an explicit policy.",
			DetailsJSON: `{"classification":"normal","policy_id":"policy-123","unexpected":"must-not-appear"}`,
			CreatedAt: base,
		},
		{
			ID: "audit-sensitive-approval", Principal: "admin", Action: "external_model_disclosure",
			ResourceType: "document", ResourceID: "private-pessoa@example.com",
			Decision: "approval",
			Reason: "Disclosure requested for pessoa@example.com with Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345.",
			Destination: "pessoa@example.com",
			OperationDigest: strings.Repeat("a", 64),
			DetailsJSON: `{"classification":"sensitive","tool":"mail_send","policy_id":"pessoa@example.com","resource":"ghp_abcdefghijklmnopqrstuvwxyz1234567890","api_key":"sk-abcdefghijklmnopqrstuvwxyz0123456789","note":"pessoa@example.com"}`,
			CreatedAt: base.Add(time.Minute),
		},
		{
			ID: "audit-normal-allow", Principal: "agent", Action: "memory_context",
			ResourceType: "memory", ResourceID: "mem-1", Decision: "allow",
			DetailsJSON: `{"classification":"normal"}`,
			CreatedAt: base.Add(2 * time.Minute),
		},
	}
	for _, entry := range entries {
		if err := db.AppendAuditEntry(context.Background(), entry); err != nil {
			t.Fatalf("AppendAuditEntry(%s) error = %v", entry.ID, err)
		}
	}

	unauthorized := apiRequest(handler, http.MethodGet, "/api/v1/audit", nil, false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated audit status = %d, want 401", unauthorized.Code)
	}

	filtered := apiRequest(handler, http.MethodGet, "/api/v1/audit?decision=deny&action=local_write", nil, true)
	if filtered.Code != http.StatusOK {
		t.Fatalf("filtered audit status = %d, body = %s", filtered.Code, filtered.Body.String())
	}
	var filteredPage auditPageResponse
	if err := json.Unmarshal(filtered.Body.Bytes(), &filteredPage); err != nil {
		t.Fatalf("decode filtered audit response: %v", err)
	}
	if filteredPage.Total != 1 || len(filteredPage.Entries) != 1 {
		t.Fatalf("filtered audit page = %+v", filteredPage)
	}
	if filteredPage.Entries[0].ID != "audit-normal-deny" {
		t.Fatalf("filtered audit entry ID = %q", filteredPage.Entries[0].ID)
	}

	private := apiRequest(handler, http.MethodGet, "/api/v1/audit?decision=approval", nil, true)
	if private.Code != http.StatusOK {
		t.Fatalf("sensitive audit status = %d, body = %s", private.Code, private.Body.String())
	}
	var privatePage auditPageResponse
	if err := json.Unmarshal(private.Body.Bytes(), &privatePage); err != nil {
		t.Fatalf("decode sensitive audit response: %v", err)
	}
	if privatePage.Total != 1 || len(privatePage.Entries) != 1 {
		t.Fatalf("sensitive audit page = %+v", privatePage)
	}
	record := privatePage.Entries[0]
	if record.ResourceID != "" || record.Destination != "" {
		t.Fatalf("sensitive resource/destination was disclosed: %+v", record)
	}
	if record.Reason != "[REDACTED]" {
		t.Fatalf("sensitive reason = %q, want redacted marker", record.Reason)
	}
	if record.Details["classification"] != "sensitive" || record.Details["tool"] != "mail_send" {
		t.Fatalf("safe detail allowlist missing expected values: %+v", record.Details)
	}
	if _, exists := record.Details["api_key"]; exists {
		t.Fatalf("credential detail was returned: %+v", record.Details)
	}
	if _, exists := record.Details["policy_id"]; exists {
		t.Fatalf("non-identifier policy detail was returned: %+v", record.Details)
	}
	if _, exists := record.Details["resource"]; exists {
		t.Fatalf("token-shaped resource detail was returned: %+v", record.Details)
	}
	if _, exists := record.Details["note"]; exists {
		t.Fatalf("unapproved detail key was returned: %+v", record.Details)
	}
	body := private.Body.String()
	for _, forbidden := range []string{
		"pessoa@example.com",
		"abcdefghijklmnopqrstuvwxyz012345",
		"sk-abcdefghijklmnopqrstuvwxyz0123456789",
		"ghp_abcdefghijklmnopqrstuvwxyz1234567890",
		"private-pessoa",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("audit response leaked sensitive value %q: %s", forbidden, body)
		}
	}
}

func TestAuditEndpointPaginatesAndRejectsInvalidFilters(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	handler := service.Handler()
	base := time.Now().UTC().Add(-5 * time.Minute)
	for i := 0; i < 3; i++ {
		err := db.AppendAuditEntry(context.Background(), storage.AuditEntry{
			ID: "audit-page-" + string(rune('1'+i)),
			Principal: "admin", Action: "local_read", ResourceType: "document",
			ResourceID: "doc-" + string(rune('1'+i)), Decision: "allow",
			DetailsJSON: `{"classification":"normal"}`,
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("AppendAuditEntry(%d) error = %v", i, err)
		}
	}

	page := apiRequest(handler, http.MethodGet, "/api/v1/audit?principal=admin&action=local_read&resource_type=document&limit=1&offset=1", nil, true)
	if page.Code != http.StatusOK {
		t.Fatalf("paginated audit status = %d, body = %s", page.Code, page.Body.String())
	}
	var result auditPageResponse
	if err := json.Unmarshal(page.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode paginated audit response: %v", err)
	}
	if result.Limit != 1 || result.Offset != 1 || result.Total != 3 || len(result.Entries) != 1 {
		t.Fatalf("unexpected audit pagination response: %+v", result)
	}

	for _, target := range []string{
		"/api/v1/audit?decision=anything",
		"/api/v1/audit?principal=admin%20OR%201%3D1",
		"/api/v1/audit?since=not-a-date",
		"/api/v1/audit?since=2027-01-02T00:00:00Z&until=2027-01-01T00:00:00Z",
		"/api/v1/audit?limit=101",
	} {
		response := apiRequest(handler, http.MethodGet, target, nil, true)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid audit query %q status = %d, body = %s", target, response.Code, response.Body.String())
		}
	}
}

func TestAuditResponseFailsClosedForUnknownOrMissingClassification(t *testing.T) {
	for _, details := range []string{
		`{"classification":"unknown"}`,
		`{"tool":"mail_send"}`,
		`not-json`,
	} {
		entry := storage.AuditEntry{
			ID: "audit-unclassified", Principal: "admin", Action: "local_read",
			ResourceType: "document", ResourceID: "private-resource-id",
			Destination: "private-destination", Decision: "allow",
			DetailsJSON: details, CreatedAt: time.Now().UTC(),
		}
		response := mapAuditEntry(entry)
		if response.ResourceID != "" || response.Destination != "" {
			t.Fatalf("unclassified audit metadata was exposed for details %q: %+v", details, response)
		}
	}
}

func TestAuditEndpointRespectsExplicitPolicyDenial(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	if err := db.SaveAccessPolicy(context.Background(), storage.AccessPolicyRecord{
		ID: "deny-audit-view", Principal: "admin", ResourceType: "audit_log",
		Classification: "normal", Action: "local_read", Effect: "deny",
		Priority: 100, ConditionsJSON: "{}",
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() error = %v", err)
	}
	response := apiRequest(service.Handler(), http.MethodGet, "/api/v1/audit", nil, true)
	if response.Code != http.StatusForbidden {
		t.Fatalf("audit request with explicit deny status = %d, want 403; body=%s", response.Code, response.Body.String())
	}
}
