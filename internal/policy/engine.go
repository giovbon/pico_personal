package policy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/storage"
)

type Action string
type Effect string

const (
	ActionLocalRead               Action = "local_read"
	ActionLocalWrite              Action = "local_write"
	ActionMemoryContext           Action = "memory_context"
	ActionExternalModelDisclosure Action = "external_model_disclosure"
	ActionToolExecute             Action = "tool_execute"
	ActionToolWrite               Action = "tool_write"
	ActionDestructiveAction       Action = "destructive_action"
	ActionExport                  Action = "export"
	ActionRevealSecret            Action = "reveal_secret"
)

const (
	EffectAllow    Effect = "allow"
	EffectDeny     Effect = "deny"
	EffectApproval Effect = "approval"
)

const (
	PrincipalAdmin  = "admin"
	PrincipalAgent  = "agent"
	PrincipalSystem = "system"
)

var validActions = map[Action]bool{
	ActionLocalRead: true, ActionLocalWrite: true, ActionMemoryContext: true,
	ActionExternalModelDisclosure: true, ActionToolExecute: true,
	ActionToolWrite: true, ActionDestructiveAction: true,
	ActionExport: true, ActionRevealSecret: true,
}

type Request struct {
	Principal       string
	Action          Action
	ResourceType    string
	ResourceID      string
	Classification  string
	Destination     string
	Purpose         string
	Tool            string
	OperationDigest string
	ConversationID  string
	TurnID          string
	At              time.Time
}

type Decision struct {
	Effect           Effect
	Allowed          bool
	RequiresApproval bool
	PolicyID         string
	GrantID          string
	Reason           string
}

type RuleConditions struct {
	Destination string `json:"destination,omitempty"`
	Purpose     string `json:"purpose,omitempty"`
	Tool        string `json:"tool,omitempty"`
}

type GrantScope struct {
	Action         Action `json:"action"`
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id,omitempty"`
	Classification string `json:"classification,omitempty"`
	Destination    string `json:"destination,omitempty"`
	Purpose        string `json:"purpose,omitempty"`
	Tool           string `json:"tool,omitempty"`
}

type GrantRequest struct {
	Principal       string
	IssuedBy        string
	Scope           GrantScope
	OperationDigest string
	ConversationID  string
	TurnID          string
	TTL             time.Duration
}

type ruleCandidate struct {
	rule        storage.AccessPolicyRecord
	specificity int
}

type Engine struct {
	store *storage.DB
	now   func() time.Time
}

func NewEngine(db *storage.DB) (*Engine, error) {
	if db == nil {
		return nil, errors.New("policy engine requires an open database")
	}
	return &Engine{store: db, now: time.Now}, nil
}

// ResourceRef keeps identifiers opaque and consistent across the owner API
// and the agent's per-record policy checks.
func ResourceRef(id string) string {
	digest := sha256.Sum256([]byte(id))
	return "r." + hex.EncodeToString(digest[:16])
}

// ComputeOperationDigest returns a SHA-256 digest of canonical operation bytes.
// Callers should serialize arguments deterministically before calculating it.
func ComputeOperationDigest(canonicalOperation []byte) string {
	sum := sha256.Sum256(canonicalOperation)
	return hex.EncodeToString(sum[:])
}

// Evaluate enforces backend policy. Explicit denies always win. Otherwise the
// most specific matching rule wins, then priority, then the more restrictive
// effect. The decision is audited before it is returned to the caller.
func (e *Engine) Evaluate(ctx context.Context, request Request) (Decision, error) {
	if e == nil || e.store == nil {
		return Decision{}, errors.New("policy engine is not initialized")
	}
	request.OperationDigest = strings.ToLower(strings.TrimSpace(request.OperationDigest))
	if err := validateRequest(request); err != nil {
		return Decision{}, err
	}
	at := request.At
	if at.IsZero() {
		at = e.now().UTC()
	} else {
		at = at.UTC()
	}

	rules, err := e.store.ListApplicableAccessPolicies(
		ctx, request.Principal, request.ResourceType, request.ResourceID,
		request.Classification, string(request.Action), at,
	)
	if err != nil {
		return Decision{}, err
	}

	matched := make([]ruleCandidate, 0, len(rules))
	for _, rule := range rules {
		var conditions RuleConditions
		if err := decodeStrictJSON([]byte(rule.ConditionsJSON), &conditions); err != nil {
			return Decision{}, fmt.Errorf("policy %q has invalid conditions: %w", rule.ID, err)
		}
		if !validMetadataToken(conditions.Destination, true) ||
			!validMetadataToken(conditions.Purpose, true) ||
			!validMetadataToken(conditions.Tool, true) {
			return Decision{}, fmt.Errorf("policy %q contains non-opaque condition metadata", rule.ID)
		}
		if !conditionsMatch(conditions, request) {
			continue
		}
		matched = append(matched, ruleCandidate{
			rule:        rule,
			specificity: ruleSpecificity(rule, conditions),
		})
	}
	sort.SliceStable(matched, func(i, j int) bool {
		left, right := matched[i], matched[j]
		if left.specificity != right.specificity {
			return left.specificity > right.specificity
		}
		if left.rule.Priority != right.rule.Priority {
			return left.rule.Priority > right.rule.Priority
		}
		if effectRank(Effect(left.rule.Effect)) != effectRank(Effect(right.rule.Effect)) {
			return effectRank(Effect(left.rule.Effect)) > effectRank(Effect(right.rule.Effect))
		}
		return left.rule.ID < right.rule.ID
	})

	decision := Decision{}
	switch {
	case request.Classification == "secret" && request.Action != ActionRevealSecret:
		decision = Decision{Effect: EffectDeny, Reason: "secret values are only accessible through the separately audited reveal path"}
	case request.Classification == "secret" && request.Principal == PrincipalAgent:
		decision = Decision{Effect: EffectDeny, Reason: "secret data is never accessible to the agent"}
	case hasExplicitDeny(matched):
		denied := firstDeny(matched)
		decision = Decision{
			Effect: EffectDeny, PolicyID: denied.rule.ID,
			Reason: "an explicit deny policy matched this request",
		}
	case len(matched) > 0:
		selected := matched[0].rule
		decision = Decision{Effect: Effect(selected.Effect), PolicyID: selected.ID}
		switch decision.Effect {
		case EffectAllow:
			decision.Allowed = true
			decision.Reason = "an explicit allow policy matched this request"
		case EffectDeny:
			decision.Reason = "an explicit deny policy matched this request"
		case EffectApproval:
			decision, err = e.tryScopedGrant(ctx, request, at, selected.ID)
			if err != nil {
				return Decision{}, err
			}
		default:
			return Decision{}, fmt.Errorf("policy %q has invalid effect %q", selected.ID, selected.Effect)
		}
	default:
		decision = e.defaultDecision(request)
		if decision.Effect == EffectApproval {
			decision, err = e.tryScopedGrant(ctx, request, at, "")
			if err != nil {
				return Decision{}, err
			}
		}
	}

	if err := e.auditDecision(ctx, request, decision, at); err != nil {
		// Never allow an operation when its security decision could not be audited.
		return Decision{}, fmt.Errorf("audit policy decision: %w", err)
	}
	return decision, nil
}

func (e *Engine) defaultDecision(request Request) Decision {
	classification := request.Classification
	action := request.Action

	if classification == "secret" {
		if request.Principal == PrincipalAdmin && action == ActionRevealSecret {
			return Decision{Effect: EffectApproval, RequiresApproval: true, Reason: "revealing a secret requires a separate audited approval"}
		}
		return Decision{Effect: EffectDeny, Reason: "secret data is denied by default"}
	}

	if classification == "sensitive" {
		switch action {
		case ActionLocalRead, ActionLocalWrite:
			if request.Principal == PrincipalAdmin || request.Principal == PrincipalSystem {
				return Decision{Effect: EffectAllow, Allowed: true, Reason: "trusted local administration of sensitive data is allowed"}
			}
		}
		return Decision{Effect: EffectApproval, RequiresApproval: true, Reason: "sensitive data requires a scoped approval for this action"}
	}

	switch action {
	case ActionLocalRead, ActionMemoryContext, ActionExternalModelDisclosure, ActionToolExecute:
		return Decision{Effect: EffectAllow, Allowed: true, Reason: "normal data is allowed for this action"}
	case ActionLocalWrite:
		if request.Principal == PrincipalAdmin || request.Principal == PrincipalSystem {
			return Decision{Effect: EffectAllow, Allowed: true, Reason: "trusted local administration is allowed"}
		}
		return Decision{Effect: EffectDeny, Reason: "local writes require an authenticated owner"}
	case ActionToolWrite, ActionDestructiveAction, ActionExport, ActionRevealSecret:
		return Decision{Effect: EffectApproval, RequiresApproval: true, Reason: "this action requires explicit confirmation"}
	default:
		return Decision{Effect: EffectDeny, Reason: "no default policy allows this action"}
	}
}

func (e *Engine) tryScopedGrant(ctx context.Context, request Request, at time.Time, policyID string) (Decision, error) {
	base := Decision{
		Effect: EffectApproval, RequiresApproval: true, PolicyID: policyID,
		Reason: "a scoped owner approval is required",
	}
	if request.OperationDigest == "" {
		return base, nil
	}
	grants, err := e.store.ListApplicableApprovalGrants(
		ctx, request.Principal, request.OperationDigest,
		request.ConversationID, request.TurnID, at,
	)
	if err != nil {
		return Decision{}, err
	}
	for _, grant := range grants {
		var scope GrantScope
		if err := decodeStrictJSON([]byte(grant.ScopeJSON), &scope); err != nil {
			return Decision{}, fmt.Errorf("approval grant %q has invalid scope: %w", grant.ID, err)
		}
		if err := validateGrantScope(scope, grant.Principal); err != nil {
			return Decision{}, fmt.Errorf("approval grant %q has invalid scope: %w", grant.ID, err)
		}
		if !grantScopeMatches(scope, request) {
			continue
		}
		consumed, err := e.store.ConsumeApprovalGrant(ctx, grant.ID, request.Principal, at)
		if err != nil {
			return Decision{}, err
		}
		if !consumed {
			continue
		}
		return Decision{
			Effect: EffectAllow, Allowed: true, PolicyID: policyID,
			GrantID: grant.ID, Reason: "a matching one-time approval grant was consumed",
		}, nil
	}
	return base, nil
}

// IssueGrant creates a short-lived, one-operation grant. Standing permissions
// belong in an explicit access policy, not in a temporary approval grant.
func (e *Engine) IssueGrant(ctx context.Context, input GrantRequest) (string, error) {
	if e == nil || e.store == nil {
		return "", errors.New("policy engine is not initialized")
	}
	if input.IssuedBy != PrincipalAdmin {
		return "", errors.New("only the authenticated owner may issue approval grants")
	}
	if !validPrincipal(input.Principal) || input.OperationDigest == "" {
		return "", errors.New("grant principal and operation digest are required")
	}
	input.OperationDigest = strings.ToLower(strings.TrimSpace(input.OperationDigest))
	if _, err := hex.DecodeString(input.OperationDigest); err != nil || len(input.OperationDigest) != 64 {
		return "", errors.New("operation digest must be a SHA-256 hex digest")
	}
	if err := validateGrantScope(input.Scope, input.Principal); err != nil {
		return "", err
	}
	if !validMetadataToken(input.ConversationID, true) || !validMetadataToken(input.TurnID, true) {
		return "", errors.New("grant conversation and turn references must be opaque identifiers")
	}
	if input.TTL <= 0 || input.TTL > 15*time.Minute {
		return "", errors.New("one-operation approval grants must expire within 15 minutes")
	}

	now := e.now().UTC()
	expires := now.Add(input.TTL)
	scopeJSON, err := json.Marshal(input.Scope)
	if err != nil {
		return "", fmt.Errorf("encode approval scope: %w", err)
	}
	id, err := randomID("grant_")
	if err != nil {
		return "", err
	}
	if err := e.store.CreateApprovalGrant(ctx, storage.ApprovalGrantRecord{
		ID: id, Principal: input.Principal, ScopeJSON: string(scopeJSON),
		OperationDigest: input.OperationDigest, ConversationID: input.ConversationID,
		TurnID: input.TurnID, IssuedBy: input.IssuedBy, IssuedAt: now, ExpiresAt: expires,
	}); err != nil {
		return "", err
	}
	if err := e.auditGrant(ctx, id, input, now); err != nil {
		// Revoke rather than leave an active grant without an audit record.
		_, _ = e.store.RevokeApprovalGrant(ctx, id, e.now().UTC())
		return "", fmt.Errorf("audit approval grant: %w", err)
	}
	return id, nil
}

// RevokeGrant permits only the owner to revoke a still-unconsumed grant.
func (e *Engine) RevokeGrant(ctx context.Context, principal, id string) (bool, error) {
	if e == nil || e.store == nil {
		return false, errors.New("policy engine is not initialized")
	}
	if principal != PrincipalAdmin {
		return false, errors.New("only the authenticated owner may revoke approval grants")
	}
	now := e.now().UTC()
	revoked, err := e.store.RevokeApprovalGrant(ctx, id, now)
	if err != nil {
		return false, err
	}
	if !revoked {
		return false, nil
	}
	auditID, err := randomID("audit_")
	if err != nil {
		return false, err
	}
	if err := e.store.AppendAuditEntry(ctx, storage.AuditEntry{
		ID: auditID, Principal: principal, Action: "approval_grant_revoke",
		Decision: "success", Reason: "owner revoked an unused approval grant",
		DetailsJSON: "{}",
		CreatedAt: now,
	}); err != nil {
		return false, fmt.Errorf("audit grant revocation: %w", err)
	}
	return true, nil
}

func (e *Engine) auditDecision(ctx context.Context, request Request, decision Decision, at time.Time) error {
	id, err := randomID("audit_")
	if err != nil {
		return err
	}
	details, err := json.Marshal(map[string]string{
		"classification": request.Classification,
		"policy_id":      decision.PolicyID,
		"grant_id":       decision.GrantID,
		"tool":           request.Tool,
	})
	if err != nil {
		return err
	}
	resourceID := request.ResourceID
	destination := request.Destination
	if request.Classification != "normal" {
		// Sensitive/secret identifiers and destinations are intentionally omitted
		// from audit metadata; the operation digest is sufficient for correlation.
		resourceID = ""
		destination = ""
	}
	return e.store.AppendAuditEntry(ctx, storage.AuditEntry{
		ID: id, Principal: request.Principal, Action: string(request.Action),
		ResourceType: request.ResourceType, ResourceID: resourceID,
		Decision: string(decision.Effect), Reason: decision.Reason,
		Destination: destination, OperationDigest: request.OperationDigest,
		ConversationID: request.ConversationID, TurnID: request.TurnID,
		DetailsJSON: string(details), CreatedAt: at,
	})
}

func (e *Engine) auditGrant(ctx context.Context, id string, input GrantRequest, at time.Time) error {
	auditID, err := randomID("audit_")
	if err != nil {
		return err
	}
	details, err := json.Marshal(map[string]string{
		"grant_id": id,
		"action":   string(input.Scope.Action),
		"resource": input.Scope.ResourceType,
	})
	if err != nil {
		return err
	}
	return e.store.AppendAuditEntry(ctx, storage.AuditEntry{
		ID: auditID, Principal: input.IssuedBy, Action: "approval_grant_issue",
		ResourceType: input.Scope.ResourceType,
		Decision: "success", OperationDigest: input.OperationDigest,
		ConversationID: input.ConversationID, TurnID: input.TurnID,
		DetailsJSON: string(details), CreatedAt: at,
	})
}

func validateRequest(request Request) error {
	if !validPrincipal(request.Principal) || !validMetadataToken(request.ResourceType, false) {
		return errors.New("policy principal and resource type must be valid opaque identifiers")
	}
	for name, value := range map[string]string{
		"resource ID": request.ResourceID,
		"destination": request.Destination,
		"purpose": request.Purpose,
		"tool": request.Tool,
		"conversation ID": request.ConversationID,
		"turn ID": request.TurnID,
	} {
		if !validMetadataToken(value, true) {
			return fmt.Errorf("policy %s must be a short opaque identifier, not free text", name)
		}
	}
	if request.OperationDigest != "" {
		digest, err := hex.DecodeString(request.OperationDigest)
		if err != nil || len(digest) != sha256.Size {
			return errors.New("operation digest must be a SHA-256 hex digest")
		}
	}
	if !validActions[request.Action] {
		return fmt.Errorf("unsupported policy action %q", request.Action)
	}
	switch request.Classification {
	case "normal", "sensitive", "secret":
	default:
		return fmt.Errorf("invalid data classification %q", request.Classification)
	}
	return nil
}

func validPrincipal(principal string) bool {
	switch principal {
	case PrincipalAdmin, PrincipalAgent, PrincipalSystem:
		return true
	}
	if strings.HasPrefix(principal, "tool:") {
		return validMetadataToken(strings.TrimPrefix(principal, "tool:"), false)
	}
	return false
}

func validMetadataToken(value string, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("_-.:/", r) {
			continue
		}
		return false
	}
	return true
}

func conditionsMatch(conditions RuleConditions, request Request) bool {
	return (conditions.Destination == "" || conditions.Destination == request.Destination) &&
		(conditions.Purpose == "" || conditions.Purpose == request.Purpose) &&
		(conditions.Tool == "" || conditions.Tool == request.Tool)
}

func ruleSpecificity(rule storage.AccessPolicyRecord, conditions RuleConditions) int {
	score := 0
	if rule.Principal != "*" {
		score += 16
	}
	if rule.ResourceType != "*" {
		score += 8
	}
	if rule.ResourceID != "" {
		score += 4
	}
	if rule.Classification != "" {
		score += 2
	}
	if conditions.Destination != "" {
		score++
	}
	if conditions.Purpose != "" {
		score++
	}
	if conditions.Tool != "" {
		score++
	}
	return score
}

func effectRank(effect Effect) int {
	switch effect {
	case EffectDeny:
		return 3
	case EffectApproval:
		return 2
	case EffectAllow:
		return 1
	default:
		return 0
	}
}

func hasExplicitDeny(candidates []ruleCandidate) bool {
	for _, item := range candidates {
		if item.rule.Effect == string(EffectDeny) {
			return true
		}
	}
	return false
}

func firstDeny(candidates []ruleCandidate) ruleCandidate {
	for _, item := range candidates {
		if item.rule.Effect == string(EffectDeny) {
			return item
		}
	}
	return candidates[0]
}

func validateGrantScope(scope GrantScope, principal string) error {
	if !validActions[scope.Action] || !validMetadataToken(scope.ResourceType, false) {
		return errors.New("grant scope must include a valid action and opaque resource type")
	}
	if !validMetadataToken(scope.ResourceID, true) ||
		!validMetadataToken(scope.Destination, true) ||
		!validMetadataToken(scope.Purpose, true) ||
		!validMetadataToken(scope.Tool, true) {
		return errors.New("grant scope metadata must use short opaque labels, not free text")
	}
	if scope.Classification != "" && scope.Classification != "normal" &&
		scope.Classification != "sensitive" && scope.Classification != "secret" {
		return errors.New("grant scope has an invalid data classification")
	}
	if scope.Classification == "secret" && principal == PrincipalAgent {
		return errors.New("the agent can never receive a grant for secret data")
	}
	if scope.Classification == "secret" && scope.Action != ActionRevealSecret {
		return errors.New("secret grants are only available for the audited reveal action")
	}
	return nil
}

func grantScopeMatches(scope GrantScope, request Request) bool {
	return scope.Action == request.Action &&
		scope.ResourceType == request.ResourceType &&
		(scope.ResourceID == "" || scope.ResourceID == request.ResourceID) &&
		(scope.Classification == "" || scope.Classification == request.Classification) &&
		(scope.Destination == "" || scope.Destination == request.Destination) &&
		(scope.Purpose == "" || scope.Purpose == request.Purpose) &&
		(scope.Tool == "" || scope.Tool == request.Tool)
}

func decodeStrictJSON(data []byte, target any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("JSON object is required")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("unexpected trailing JSON value")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func randomID(prefix string) (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", fmt.Errorf("generate policy identifier: %w", err)
	}
	return prefix + hex.EncodeToString(bytes[:]), nil
}
