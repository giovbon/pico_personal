package policy

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/storage"
)

func newTestEngine(t *testing.T) (*Engine, *storage.DB, time.Time) {
	t.Helper()
	db, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatalf("db.Migrate() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	engine, err := NewEngine(db)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}
	baseTime := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	engine.now = func() time.Time { return baseTime }
	return engine, db, baseTime
}

func TestDefaultDecisionsSeparateNormalSensitiveAndSecret(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()

	tests := []struct {
		name           string
		request        Request
		wantEffect     Effect
		wantAllowed    bool
		wantApproval   bool
	}{
		{
			name: "normal memory context",
			request: Request{Principal: PrincipalAgent, Action: ActionMemoryContext,
				ResourceType: "memory", ResourceID: "mem-1", Classification: "normal"},
			wantEffect: EffectAllow, wantAllowed: true,
		},
		{
			name: "normal local read remains available to agent",
			request: Request{Principal: PrincipalAgent, Action: ActionLocalRead,
				ResourceType: "document", ResourceID: "doc-1", Classification: "normal"},
			wantEffect: EffectAllow, wantAllowed: true,
		},
		{
			name: "owner local write is allowed",
			request: Request{Principal: PrincipalAdmin, Action: ActionLocalWrite,
				ResourceType: "document", ResourceID: "doc-1", Classification: "normal"},
			wantEffect: EffectAllow, wantAllowed: true,
		},
		{
			name: "agent local write is denied",
			request: Request{Principal: PrincipalAgent, Action: ActionLocalWrite,
				ResourceType: "document", ResourceID: "doc-1", Classification: "normal"},
			wantEffect: EffectDeny,
		},
		{
			name: "owner can locally edit sensitive content",
			request: Request{Principal: PrincipalAdmin, Action: ActionLocalWrite,
				ResourceType: "document", ResourceID: "doc-private", Classification: "sensitive"},
			wantEffect: EffectAllow, wantAllowed: true,
		},
		{
			name: "sensitive external disclosure",
			request: Request{Principal: PrincipalAgent, Action: ActionExternalModelDisclosure,
				ResourceType: "memory", ResourceID: "mem-private", Classification: "sensitive",
				Destination: "provider-a", Purpose: "answer"},
			wantEffect: EffectApproval, wantApproval: true,
		},
		{
			name: "sensitive trusted local inspection",
			request: Request{Principal: PrincipalAdmin, Action: ActionLocalRead,
				ResourceType: "memory", ResourceID: "mem-private", Classification: "sensitive"},
			wantEffect: EffectAllow, wantAllowed: true,
		},
		{
			name: "secret denied to agent",
			request: Request{Principal: PrincipalAgent, Action: ActionExternalModelDisclosure,
				ResourceType: "credential", ResourceID: "cred-1", Classification: "secret",
				Destination: "provider-a"},
			wantEffect: EffectDeny,
		},
		{
			name: "secret reveal requires separate approval",
			request: Request{Principal: PrincipalAdmin, Action: ActionRevealSecret,
				ResourceType: "credential", ResourceID: "cred-1", Classification: "secret"},
			wantEffect: EffectApproval, wantApproval: true,
		},
		{
			name: "destructive action requires approval",
			request: Request{Principal: PrincipalAgent, Action: ActionDestructiveAction,
				ResourceType: "document", ResourceID: "doc-1", Classification: "normal"},
			wantEffect: EffectApproval, wantApproval: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, err := engine.Evaluate(ctx, test.request)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			if decision.Effect != test.wantEffect || decision.Allowed != test.wantAllowed ||
				decision.RequiresApproval != test.wantApproval {
				t.Fatalf("decision = %+v; want effect=%s allowed=%v approval=%v",
					decision, test.wantEffect, test.wantAllowed, test.wantApproval)
			}
		})
	}

	audit, err := db.ListAuditEntries(ctx, 100)
	if err != nil {
		t.Fatalf("ListAuditEntries() error = %v", err)
	}
	if len(audit) != len(tests) {
		t.Fatalf("audit entries = %d, want %d", len(audit), len(tests))
	}
	for _, entry := range audit {
		if strings.Contains(entry.ResourceID, "private") || strings.Contains(entry.Destination, "provider-a") {
			t.Fatalf("sensitive audit fields were not redacted: %+v", entry)
		}
	}
}

func TestExplicitDenyOverridesMoreSpecificAllow(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()

	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "specific-allow", Principal: PrincipalAgent, ResourceType: "memory",
		ResourceID: "mem-1", Classification: "normal", Action: string(ActionMemoryContext),
		Effect: "allow", Priority: 100,
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() allow error = %v", err)
	}
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "global-deny", Principal: "*", ResourceType: "*",
		Action: string(ActionMemoryContext), Effect: "deny", Priority: 0,
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() deny error = %v", err)
	}

	decision, err := engine.Evaluate(ctx, Request{
		Principal: PrincipalAgent, Action: ActionMemoryContext,
		ResourceType: "memory", ResourceID: "mem-1", Classification: "normal",
	})
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	if decision.Effect != EffectDeny || decision.Allowed {
		t.Fatalf("decision = %+v, want explicit deny", decision)
	}
	if decision.PolicyID != "global-deny" {
		t.Fatalf("PolicyID = %q, want global-deny", decision.PolicyID)
	}
}

func TestMoreSpecificApprovalOverridesBroadAllow(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()

	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "broad-allow", Principal: PrincipalAgent, ResourceType: "*",
		Action: string(ActionExternalModelDisclosure), Effect: "allow", Priority: 1000,
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() broad error = %v", err)
	}
	conditions, _ := json.Marshal(RuleConditions{
		Destination: "provider-a",
		Purpose: "answer",
	})
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "sensitive-approval", Principal: PrincipalAgent, ResourceType: "memory",
		Classification: "sensitive", Action: string(ActionExternalModelDisclosure),
		Effect: "approval", Priority: 1, ConditionsJSON: string(conditions),
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() specific error = %v", err)
	}

	request := Request{
		Principal: PrincipalAgent, Action: ActionExternalModelDisclosure,
		ResourceType: "memory", ResourceID: "mem-1", Classification: "sensitive",
		Destination: "provider-a", Purpose: "answer",
	}
	decision, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() specific request error = %v", err)
	}
	if decision.Effect != EffectApproval || !decision.RequiresApproval {
		t.Fatalf("decision = %+v, want specific approval", decision)
	}

	request.Destination = "provider-b"
	decision, err = engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() broad request error = %v", err)
	}
	if decision.Effect != EffectAllow || !decision.Allowed || decision.PolicyID != "broad-allow" {
		t.Fatalf("decision = %+v, want broad allow outside the constrained destination", decision)
	}
}

func TestSecretCannotBeAllowedToAgentByPolicy(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "unsafe-secret-allow", Principal: PrincipalAgent, ResourceType: "*",
		Classification: "secret", Action: string(ActionExternalModelDisclosure),
		Effect: "allow", Priority: 10000,
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() error = %v", err)
	}

	decision, err := engine.Evaluate(ctx, Request{
		Principal: PrincipalAgent, Action: ActionExternalModelDisclosure,
		ResourceType: "credential", ResourceID: "cred-1", Classification: "secret",
		Destination: "provider-a",
	})
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	if decision.Effect != EffectDeny || decision.Allowed {
		t.Fatalf("decision = %+v, want non-overridable secret deny", decision)
	}
}

func TestScopedGrantIsOperationBoundAndSingleUse(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()
	conversationID, err := db.EnsureConversation(ctx, storage.ConversationInput{
		ID: "conv-policy", Channel: "telegram", ExternalChatRef: "local-v1.policy-chat",
	})
	if err != nil {
		t.Fatalf("EnsureConversation() error = %v", err)
	}
	otherConversationID, err := db.EnsureConversation(ctx, storage.ConversationInput{
		ID: "conv-policy-other", Channel: "telegram", ExternalChatRef: "local-v1.policy-chat-other",
	})
	if err != nil {
		t.Fatalf("EnsureConversation() other error = %v", err)
	}
	canonical := []byte(`{"tool":"gmail_send","to":"pessoa@example.com","subject":"invoice"}`)
	digest := ComputeOperationDigest(canonical)
	request := Request{
		Principal: "tool:gmail_send", Action: ActionToolWrite,
		ResourceType: "tool", ResourceID: "gmail_send", Classification: "sensitive",
		Destination: "gmail", Purpose: "send_message", Tool: "gmail_send",
		OperationDigest: digest, ConversationID: conversationID, TurnID: "turn-1",
	}

	before, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() before grant error = %v", err)
	}
	if before.Effect != EffectApproval || !before.RequiresApproval {
		t.Fatalf("decision before grant = %+v, want approval", before)
	}

	grantID, err := engine.IssueGrant(ctx, GrantRequest{
		Principal: request.Principal, IssuedBy: PrincipalAdmin,
		Scope: GrantScope{
			Action: ActionToolWrite, ResourceType: "tool", ResourceID: "gmail_send",
			Classification: "sensitive", Destination: "gmail",
			Purpose: "send_message", Tool: "gmail_send",
		},
		OperationDigest: digest, ConversationID: request.ConversationID,
		TurnID: request.TurnID, TTL: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueGrant() error = %v", err)
	}

	wrongConversation := request
	wrongConversation.ConversationID = otherConversationID
	mismatch, err := engine.Evaluate(ctx, wrongConversation)
	if err != nil {
		t.Fatalf("Evaluate() wrong conversation error = %v", err)
	}
	if mismatch.Effect != EffectApproval || !mismatch.RequiresApproval {
		t.Fatalf("wrong-conversation decision = %+v, want approval_required", mismatch)
	}

	approved, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() with grant error = %v", err)
	}
	if !approved.Allowed || approved.Effect != EffectAllow || approved.GrantID != grantID {
		t.Fatalf("decision with grant = %+v, want one-time allow", approved)
	}

	replay, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() replay error = %v", err)
	}
	if replay.Effect != EffectApproval || !replay.RequiresApproval {
		t.Fatalf("replayed grant decision = %+v, want approval_required", replay)
	}

	changed := request
	changed.OperationDigest = ComputeOperationDigest([]byte(`{"tool":"gmail_send","to":"other@example.com","subject":"invoice"}`))
	different, err := engine.Evaluate(ctx, changed)
	if err != nil {
		t.Fatalf("Evaluate() different operation error = %v", err)
	}
	if different.Effect != EffectApproval || !different.RequiresApproval {
		t.Fatalf("different operation decision = %+v, want approval_required", different)
	}

	audit, err := db.ListAuditEntries(ctx, 100)
	if err != nil {
		t.Fatalf("ListAuditEntries() error = %v", err)
	}
	for _, entry := range audit {
		if strings.Contains(entry.DetailsJSON, "pessoa@example.com") {
			t.Fatalf("audit log leaked an operation value: %+v", entry)
		}
	}
}

func TestExpiredAndRevokedGrantsCannotAuthorize(t *testing.T) {
	engine, _, base := newTestEngine(t)
	ctx := context.Background()
	digest := ComputeOperationDigest([]byte("operation-one"))
	request := Request{
		Principal: PrincipalAgent, Action: ActionExternalModelDisclosure,
		ResourceType: "memory", ResourceID: "mem-1", Classification: "sensitive",
		Destination: "provider-a", Purpose: "answer",
		OperationDigest: digest, TurnID: "turn-1",
	}
	grantID, err := engine.IssueGrant(ctx, GrantRequest{
		Principal: PrincipalAgent, IssuedBy: PrincipalAdmin,
		Scope: GrantScope{
			Action: ActionExternalModelDisclosure, ResourceType: "memory",
			ResourceID: "mem-1", Classification: "sensitive",
			Destination: "provider-a", Purpose: "answer",
		},
		OperationDigest: digest, TurnID: "turn-1",
		TTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueGrant() error = %v", err)
	}

	engine.now = func() time.Time { return base.Add(2 * time.Minute) }
	expired, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() expired grant error = %v", err)
	}
	if expired.Effect != EffectApproval {
		t.Fatalf("expired grant decision = %+v, want approval_required", expired)
	}

	engine.now = func() time.Time { return base }
	revoked, err := engine.RevokeGrant(ctx, PrincipalAdmin, grantID)
	if err != nil || !revoked {
		t.Fatalf("RevokeGrant() = %v, %v; want true, nil", revoked, err)
	}
	rejected, err := engine.Evaluate(ctx, request)
	if err != nil {
		t.Fatalf("Evaluate() revoked grant error = %v", err)
	}
	if rejected.Effect != EffectApproval {
		t.Fatalf("revoked grant decision = %+v, want approval_required", rejected)
	}
}

func TestIssueGrantRequiresOwnerAndShortExpiry(t *testing.T) {
	engine, _, _ := newTestEngine(t)
	input := GrantRequest{
		Principal: PrincipalAgent, IssuedBy: PrincipalAgent,
		Scope: GrantScope{Action: ActionToolWrite, ResourceType: "tool"},
		OperationDigest: ComputeOperationDigest([]byte("operation")),
		TTL: time.Minute,
	}
	if _, err := engine.IssueGrant(context.Background(), input); err == nil {
		t.Fatal("IssueGrant() allowed a non-admin issuer")
	}
	input.IssuedBy = PrincipalAdmin
	input.TTL = 16 * time.Minute
	if _, err := engine.IssueGrant(context.Background(), input); err == nil {
		t.Fatal("IssueGrant() accepted a grant longer than 15 minutes")
	}
}

func TestEvaluateRejectsUnknownPolicyConditionFields(t *testing.T) {
	engine, db, _ := newTestEngine(t)
	ctx := context.Background()
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "malformed-conditions", Principal: PrincipalAgent, ResourceType: "memory",
		Action: string(ActionMemoryContext), Effect: "allow",
		ConditionsJSON: `{"destinaton":"provider-a"}`,
	}); err != nil {
		t.Fatalf("SaveAccessPolicy() error = %v", err)
	}
	_, err := engine.Evaluate(ctx, Request{
		Principal: PrincipalAgent, Action: ActionMemoryContext,
		ResourceType: "memory", ResourceID: "mem-1", Classification: "normal",
		Destination: "provider-a",
	})
	if err == nil {
		t.Fatal("Evaluate() ignored an unknown policy condition field")
	}
}

func TestComputeOperationDigestIsStable(t *testing.T) {
	input := []byte(`{"action":"send","to":"a@example.com"}`)
	first := ComputeOperationDigest(input)
	second := ComputeOperationDigest(input)
	if first != second || len(first) != 64 {
		t.Fatalf("digest = %q and %q; want stable 64-character SHA-256", first, second)
	}
}

func TestEvaluateRejectsFreeTextMetadata(t *testing.T) {
	engine, _, _ := newTestEngine(t)

	request := Request{
		Principal: PrincipalAgent, Action: ActionMemoryContext,
		ResourceType: "memory", ResourceID: "pessoa@example.com",
		Classification: "normal",
	}
	if _, err := engine.Evaluate(context.Background(), request); err == nil {
		t.Fatal("Evaluate() accepted a free-text resource ID that could leak into audit metadata")
	}

	request.ResourceID = "mem-1"
	request.OperationDigest = "raw user supplied content"
	if _, err := engine.Evaluate(context.Background(), request); err == nil {
		t.Fatal("Evaluate() accepted a non-digest operation value")
	}
}

func TestIssueGrantRejectsFreeTextScope(t *testing.T) {
	engine, _, _ := newTestEngine(t)
	_, err := engine.IssueGrant(context.Background(), GrantRequest{
		Principal: PrincipalAgent, IssuedBy: PrincipalAdmin,
		Scope: GrantScope{
			Action: ActionToolWrite, ResourceType: "tool",
			Purpose: "send this private message to pessoa@example.com",
		},
		OperationDigest: ComputeOperationDigest([]byte("payload")),
		TTL: time.Minute,
	})
	if err == nil {
		t.Fatal("IssueGrant() accepted free text in a scope field")
	}
}
