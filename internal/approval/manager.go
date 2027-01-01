package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

// Manager coordinates a synchronous PicoClaw approval hook with the durable
// request queue consumed by the separate Telegram polling service.
type Manager struct {
	db           *storage.DB
	keyring      *security.Keyring
	engine       *policy.Engine
	waitTimeout  time.Duration
	pollInterval time.Duration
}

func NewManager(db *storage.DB, keyring *security.Keyring, engine *policy.Engine, waitTimeout time.Duration) (*Manager, error) {
	if db == nil || keyring == nil || engine == nil {
		return nil, errors.New("approval manager requires storage, keyring and policy engine")
	}
	if waitTimeout <= 0 {
		waitTimeout = 90 * time.Second
	}
	if waitTimeout > 2*time.Minute {
		return nil, errors.New("approval wait timeout cannot exceed two minutes")
	}
	return &Manager{
		db: db, keyring: keyring, engine: engine,
		waitTimeout: waitTimeout, pollInterval: 200 * time.Millisecond,
	}, nil
}

// Authorize evaluates a tool operation. It returns immediately for policy
// allow/deny decisions; approval decisions are persisted encrypted and wait for
// the authenticated Telegram owner. Any missing, expired or ambiguous result
// fails closed.
func (m *Manager) Authorize(ctx context.Context, request policy.Request, operation []byte) (bool, string, error) {
	if m == nil || m.db == nil || m.keyring == nil || m.engine == nil {
		return false, "approval service is not configured", errors.New("approval manager is not initialized")
	}
	if request.Classification == "secret" {
		return false, "secret-bearing tool arguments cannot be approved", nil
	}
	if len(operation) == 0 {
		return false, "empty tool operation cannot be approved", errors.New("approval operation is empty")
	}
	if _, redacted := security.RedactSecrets(string(operation)); redacted {
		return false, "credential-bearing tool arguments cannot be approved", nil
	}
	if policy.ComputeOperationDigest(operation) != request.OperationDigest {
		return false, "tool operation digest did not match its payload", errors.New("tool approval digest mismatch")
	}
	decision, err := m.engine.Evaluate(ctx, request)
	if err != nil {
		return false, "policy evaluation failed", fmt.Errorf("evaluate approval request: %w", err)
	}
	if decision.Allowed {
		return true, decision.Reason, nil
	}
	if decision.Effect != policy.EffectApproval && !decision.RequiresApproval {
		return false, decision.Reason, nil
	}
	if !approvalPreviewFits(operation) {
		return false, "approval arguments cannot fit in a complete Telegram preview; operation blocked", nil
	}

	requestID, err := newRequestID()
	if err != nil {
		return false, "could not create approval request", err
	}
	associatedData, err := security.AssociatedData("approval_request", requestID+":"+request.OperationDigest)
	if err != nil {
		return false, "could not protect approval request", err
	}
	sealed, err := m.keyring.Encrypt(operation, associatedData)
	if err != nil {
		return false, "could not protect approval request", fmt.Errorf("encrypt approval operation: %w", err)
	}
	now := time.Now().UTC()
	expiresAt := now.Add(m.waitTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expiresAt) {
		expiresAt = deadline
	}
	if !expiresAt.After(now) {
		return false, "approval window has already expired", nil
	}

	record := storage.ApprovalRequestRecord{
		ID: requestID, Principal: request.Principal, Action: string(request.Action),
		ResourceType: request.ResourceType, ResourceID: request.ResourceID,
		Classification: request.Classification, Destination: request.Destination,
		Purpose: request.Purpose, Tool: request.Tool,
		OperationDigest: request.OperationDigest, ConversationID: request.ConversationID,
		TurnID: request.TurnID, SealedOperation: sealed,
		EncryptionKeyID: m.keyring.KeyID(), Status: "pending",
		CreatedAt: now, ExpiresAt: expiresAt,
	}
	if err := m.db.CreateApprovalRequest(ctx, record); err != nil {
		return false, "could not persist approval request", err
	}

	decisionRecord, err := m.waitForDecision(ctx, requestID, expiresAt)
	if err != nil {
		return false, "approval could not be verified", err
	}
	switch decisionRecord.Status {
	case "rejected":
		return false, "the owner rejected this operation", nil
	case "expired", "cancelled":
		return false, "owner approval was not received before the request expired", nil
	case "approved":
		if err := m.verifyDecisionProof(decisionRecord, request.OperationDigest); err != nil {
			return false, "Telegram approval proof is invalid; operation blocked", err
		}
		return m.issueAndConsumeGrant(ctx, request)
	default:
		return false, "approval request ended without a valid decision", nil
	}
}

func (m *Manager) waitForDecision(ctx context.Context, requestID string, expiresAt time.Time) (storage.ApprovalRequestRecord, error) {
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	timer := time.NewTimer(time.Until(expiresAt))
	defer timer.Stop()

	for {
		record, err := m.db.GetApprovalRequest(ctx, requestID)
		if err != nil {
			return storage.ApprovalRequestRecord{}, err
		}
		switch record.Status {
		case "approved", "rejected", "expired", "cancelled":
			return record, nil
		case "pending":
		default:
			return storage.ApprovalRequestRecord{}, fmt.Errorf("approval request has unexpected state %q", record.Status)
		}

		select {
		case <-ctx.Done():
			_ = m.cancelRequest(requestID)
			return storage.ApprovalRequestRecord{}, ctx.Err()
		case <-timer.C:
			if err := m.expireRequest(requestID); err != nil {
				return storage.ApprovalRequestRecord{}, err
			}
		case <-ticker.C:
		}
	}
}

func (m *Manager) verifyDecisionProof(record storage.ApprovalRequestRecord, expectedDigest string) error {
	if record.Status != "approved" || record.DecidedBy != "telegram_owner" ||
		record.DecidedAt == nil || record.DecisionProof == "" ||
		record.OperationDigest != expectedDigest {
		return errors.New("approval decision metadata is incomplete or untrusted")
	}
	expected, err := m.keyring.Token(
		"approval-decision:"+record.ID,
		approvalDecisionMaterial(record.Status, record.DecidedBy, record.OperationDigest, *record.DecidedAt),
	)
	if err != nil {
		return fmt.Errorf("compute Telegram approval proof: %w", err)
	}
	if !hmac.Equal([]byte(expected), []byte(record.DecisionProof)) {
		return errors.New("Telegram approval decision HMAC did not match")
	}
	return nil
}

func approvalDecisionMaterial(status, decidedBy, operationDigest string, at time.Time) string {
	return status + "|" + decidedBy + "|" + operationDigest + "|" + at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
}

func (m *Manager) issueAndConsumeGrant(ctx context.Context, request policy.Request) (bool, string, error) {
	grantID, err := m.engine.IssueGrant(ctx, policy.GrantRequest{
		Principal: request.Principal, IssuedBy: policy.PrincipalAdmin,
		Scope: policy.GrantScope{
			Action: request.Action, ResourceType: request.ResourceType,
			ResourceID: request.ResourceID, Classification: request.Classification,
			Destination: request.Destination, Purpose: request.Purpose, Tool: request.Tool,
		},
		OperationDigest: request.OperationDigest,
		ConversationID: request.ConversationID, TurnID: request.TurnID,
		TTL: 30 * time.Second,
	})
	if err != nil {
		return false, "approved operation could not be authorized", err
	}

	// Re-evaluate the exact same request. The existing engine atomically consumes
	// the one-operation grant, while any newly-added explicit deny still wins.
	decision, err := m.engine.Evaluate(ctx, request)
	if err != nil {
		_, _ = m.engine.RevokeGrant(ctx, policy.PrincipalAdmin, grantID)
		return false, "approved operation could not be verified", err
	}
	if !decision.Allowed || decision.GrantID != grantID {
		_, _ = m.engine.RevokeGrant(ctx, policy.PrincipalAdmin, grantID)
		return false, "approved operation no longer matches policy", nil
	}
	return true, "owner approved this exact operation", nil
}

func (m *Manager) cancelRequest(id string) error {
	now := time.Now().UTC()
	auditID, err := newAuditID()
	if err != nil {
		return err
	}
	_, err = m.db.CancelApprovalRequest(context.Background(), id, auditID, now)
	return err
}

func (m *Manager) expireRequest(id string) error {
	now := time.Now().UTC()
	auditID, err := newAuditID()
	if err != nil {
		return err
	}
	_, err = m.db.ExpireApprovalRequest(context.Background(), id, auditID, now)
	return err
}

func newRequestID() (string, error) { return randomID("apr_") }
func newAuditID() (string, error)   { return randomID("audit_") }

func randomID(prefix string) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate approval identifier: %w", err)
	}
	return prefix + hex.EncodeToString(value[:]), nil
}

func normalizeOwnerID(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("Telegram owner ID is required")
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return "", errors.New("Telegram owner ID must be numeric")
		}
	}
	if strings.Trim(value, "0") == "" {
		return "", errors.New("Telegram owner ID must be positive")
	}
	return value, nil
}

func approvalPreviewFits(operation []byte) bool {
	var payload struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(operation, &payload); err != nil || len(payload.Arguments) == 0 {
		return false
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, payload.Arguments, "", "  "); err != nil {
		return false
	}
	return pretty.Len() <= 3000
}
