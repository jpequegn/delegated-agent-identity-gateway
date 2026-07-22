package grant

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"
	_ "modernc.org/sqlite"
)

type Status string
type ErrorCode string

const (
	StatusRequested      Status = "requested"
	StatusApproved       Status = "approved"
	StatusActive         Status = "active"
	StatusReviewRequired Status = "review_required"
	StatusExhausted      Status = "exhausted"
	StatusExpired        Status = "expired"
	StatusRevoked        Status = "revoked"

	ErrInvalidGrant      ErrorCode = "INVALID_GRANT"
	ErrGrantNotFound     ErrorCode = "GRANT_NOT_FOUND"
	ErrGrantInactive     ErrorCode = "GRANT_INACTIVE"
	ErrGrantMismatch     ErrorCode = "GRANT_MISMATCH"
	ErrGrantExpired      ErrorCode = "GRANT_EXPIRED"
	ErrGrantExhausted    ErrorCode = "GRANT_EXHAUSTED"
	ErrGrantCatalogStale ErrorCode = "GRANT_CATALOG_STALE"
	ErrAttenuation       ErrorCode = "GRANT_ATTENUATION_INVALID"
)

type GrantError struct {
	Code    ErrorCode
	Message string
}

func (e *GrantError) Error() string {
	return string(e.Code) + ": " + e.Message
}

type Request struct {
	ID              string
	ParentID        string
	SubjectID       string
	AgentID         string
	CapabilityID    string
	ResourcePattern string
	Purpose         string
	Environment     string
	MaxCalls        int
	MaxCostCents    int64
	NotBefore       time.Time
	ExpiresAt       time.Time
	CatalogVersion  string
	PolicyVersion   string
}

type Approval struct {
	ApprovedBy          string
	AllowedCapabilities []string
	ResourcePattern     string
	MaxCalls            int
	MaxCostCents        int64
	ExpiresAt           time.Time
	ApprovalID          string
}

type Grant struct {
	ID              string    `json:"id"`
	ParentID        string    `json:"parent_id,omitempty"`
	SubjectID       string    `json:"subject_id"`
	AgentID         string    `json:"agent_id"`
	CapabilityID    string    `json:"capability_id"`
	ResourcePattern string    `json:"resource_pattern"`
	Purpose         string    `json:"purpose"`
	Environment     string    `json:"environment"`
	MaxCalls        int       `json:"max_calls"`
	UsedCalls       int       `json:"used_calls"`
	MaxCostCents    int64     `json:"max_cost_cents"`
	UsedCostCents   int64     `json:"used_cost_cents"`
	NotBefore       time.Time `json:"not_before"`
	ExpiresAt       time.Time `json:"expires_at"`
	CatalogVersion  string    `json:"catalog_version"`
	PolicyVersion   string    `json:"policy_version"`
	ApprovalID      string    `json:"approval_id,omitempty"`
	Status          Status    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type Match struct {
	GrantID        string
	SubjectID      string
	AgentID        string
	CapabilityID   string
	Resource       string
	Environment    string
	CatalogVersion string
	CostCents      int64
}

type ApprovalPacket struct {
	SchemaVersion    string    `json:"schema_version"`
	GrantID          string    `json:"grant_id"`
	Intent           string    `json:"intent"`
	SubjectID        string    `json:"subject_id"`
	AgentID          string    `json:"agent_id"`
	CapabilityID     string    `json:"capability_id"`
	ResourcePattern  string    `json:"resource_pattern"`
	Purpose          string    `json:"purpose"`
	Environment      string    `json:"environment"`
	MaximumCalls     int       `json:"maximum_calls"`
	MaximumCostCents int64     `json:"maximum_cost_cents"`
	SideEffects      string    `json:"side_effects"`
	ExpiresAt        time.Time `json:"expires_at"`
	Alternatives     []string  `json:"alternatives"`
}

type Store struct {
	db    *sql.DB
	clock func() time.Time
}

func Open(dataSourceName string, clock func() time.Time) (*Store, error) {
	if dataSourceName == "" || clock == nil {
		return nil, errors.New("grant store requires a data source and clock")
	}
	database, err := sql.Open("sqlite", dataSourceName)
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(1)
	store := &Store{db: database, clock: clock}
	if err := store.initialize(); err != nil {
		_ = database.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initialize() error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS delegated_grants (
            id TEXT PRIMARY KEY,
            parent_id TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            capability_id TEXT NOT NULL,
            resource_pattern TEXT NOT NULL,
            purpose TEXT NOT NULL,
            environment TEXT NOT NULL,
            max_calls INTEGER NOT NULL,
            used_calls INTEGER NOT NULL,
            max_cost_cents INTEGER NOT NULL,
            used_cost_cents INTEGER NOT NULL,
            not_before TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            catalog_version TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            approval_id TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )`,
		`CREATE TABLE IF NOT EXISTS grant_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            grant_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            details_json TEXT NOT NULL
        )`,
		`CREATE TRIGGER IF NOT EXISTS grant_events_no_update BEFORE UPDATE ON grant_events BEGIN SELECT RAISE(ABORT, 'grant events are append-only'); END`,
		`CREATE TRIGGER IF NOT EXISTS grant_events_no_delete BEFORE DELETE ON grant_events BEGIN SELECT RAISE(ABORT, 'grant events are append-only'); END`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize grant store: %w", err)
		}
	}
	return nil
}

func (s *Store) Request(ctx context.Context, request Request) (Grant, error) {
	if err := validateRequest(request, s.clock()); err != nil {
		return Grant{}, err
	}
	now := s.clock().UTC()
	grant := Grant{
		ID: request.ID, ParentID: request.ParentID, SubjectID: request.SubjectID, AgentID: request.AgentID,
		CapabilityID: request.CapabilityID, ResourcePattern: request.ResourcePattern, Purpose: request.Purpose,
		Environment: request.Environment, MaxCalls: request.MaxCalls, MaxCostCents: request.MaxCostCents,
		NotBefore: request.NotBefore.UTC(), ExpiresAt: request.ExpiresAt.UTC(), CatalogVersion: request.CatalogVersion,
		PolicyVersion: request.PolicyVersion, Status: StatusRequested, CreatedAt: now, UpdatedAt: now,
	}
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Grant{}, err
	}
	defer func() { _ = transaction.Rollback() }()
	if err := insertGrant(ctx, transaction, grant); err != nil {
		return Grant{}, err
	}
	if err := appendEvent(ctx, transaction, grant.ID, "requested", now, map[string]any{"capability_id": grant.CapabilityID}); err != nil {
		return Grant{}, err
	}
	if err := transaction.Commit(); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (s *Store) Approve(ctx context.Context, grantID string, approval Approval) (Grant, error) {
	grant, err := s.Get(ctx, grantID)
	if err != nil {
		return Grant{}, err
	}
	if grant.Status != StatusRequested || approval.ApprovedBy != grant.SubjectID || approval.ApprovalID == "" ||
		!slices.Contains(approval.AllowedCapabilities, grant.CapabilityID) {
		return Grant{}, grantError(ErrInvalidGrant, "approval does not match subject authority or requested capability")
	}
	if !resourceNarrower(grant.ResourcePattern, approval.ResourcePattern) || approval.MaxCalls < 1 || approval.MaxCalls > grant.MaxCalls ||
		approval.MaxCostCents < 0 || approval.MaxCostCents > grant.MaxCostCents || !approval.ExpiresAt.After(s.clock()) || approval.ExpiresAt.After(grant.ExpiresAt) {
		return Grant{}, grantError(ErrAttenuation, "approval expands requested resource, budget, or time")
	}
	grant.ResourcePattern = approval.ResourcePattern
	grant.MaxCalls = approval.MaxCalls
	grant.MaxCostCents = approval.MaxCostCents
	grant.ExpiresAt = approval.ExpiresAt.UTC()
	grant.ApprovalID = approval.ApprovalID
	grant.Status = StatusApproved
	grant.UpdatedAt = s.clock().UTC()
	if err := s.saveWithEvent(ctx, grant, "approved", map[string]any{"approval_id": grant.ApprovalID}); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (s *Store) Activate(ctx context.Context, grantID string) (Grant, error) {
	grant, err := s.Get(ctx, grantID)
	if err != nil {
		return Grant{}, err
	}
	if grant.Status != StatusApproved || s.clock().Before(grant.NotBefore) || !grant.ExpiresAt.After(s.clock()) {
		return Grant{}, grantError(ErrGrantInactive, "approved grant is not within its activation window")
	}
	grant.Status = StatusActive
	grant.UpdatedAt = s.clock().UTC()
	if err := s.saveWithEvent(ctx, grant, "activated", map[string]any{}); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (s *Store) Attenuate(ctx context.Context, parentID string, request Request) (Grant, error) {
	parent, err := s.Get(ctx, parentID)
	if err != nil {
		return Grant{}, err
	}
	if parent.Status != StatusActive {
		return Grant{}, grantError(ErrGrantInactive, "parent grant is not active")
	}
	if request.SubjectID != parent.SubjectID || request.AgentID != parent.AgentID || request.CapabilityID != parent.CapabilityID ||
		request.Purpose != parent.Purpose || request.Environment != parent.Environment || request.CatalogVersion != parent.CatalogVersion ||
		!resourceNarrower(parent.ResourcePattern, request.ResourcePattern) || request.MaxCalls > parent.MaxCalls-parent.UsedCalls ||
		request.MaxCostCents > parent.MaxCostCents-parent.UsedCostCents || request.NotBefore.Before(parent.NotBefore) || request.ExpiresAt.After(parent.ExpiresAt) {
		return Grant{}, grantError(ErrAttenuation, "child grant is not a strict subset of parent authority")
	}
	if err := validateRequest(request, s.clock()); err != nil {
		return Grant{}, err
	}
	request.ParentID = parent.ID
	child, err := s.Request(ctx, request)
	if err != nil {
		return Grant{}, err
	}
	child.Status = StatusActive
	child.ApprovalID = parent.ApprovalID
	child.UpdatedAt = s.clock().UTC()
	if err := s.saveWithEvent(ctx, child, "attenuated", map[string]any{"parent_id": parent.ID}); err != nil {
		return Grant{}, err
	}
	return child, nil
}

func (s *Store) Consume(ctx context.Context, match Match) (Grant, error) {
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Grant{}, err
	}
	defer func() { _ = transaction.Rollback() }()
	grant, err := getGrant(ctx, transaction.QueryRowContext(ctx, selectGrant+` WHERE id = ?`, match.GrantID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Grant{}, grantError(ErrGrantNotFound, "grant does not exist")
		}
		return Grant{}, err
	}
	now := s.clock().UTC()
	if !grant.ExpiresAt.After(now) {
		grant.Status = StatusExpired
		grant.UpdatedAt = now
		if err := updateGrant(ctx, transaction, grant); err != nil {
			return Grant{}, err
		}
		if err := appendEvent(ctx, transaction, grant.ID, "expired", now, map[string]any{}); err != nil {
			return Grant{}, err
		}
		if err := transaction.Commit(); err != nil {
			return Grant{}, err
		}
		return Grant{}, grantError(ErrGrantExpired, "grant has expired")
	}
	if grant.Status == StatusExhausted || grant.UsedCalls >= grant.MaxCalls || grant.UsedCostCents+match.CostCents > grant.MaxCostCents {
		return Grant{}, grantError(ErrGrantExhausted, "grant call or cost budget is exhausted")
	}
	if grant.Status != StatusActive {
		return Grant{}, grantError(ErrGrantInactive, "grant is not active")
	}
	if match.SubjectID != grant.SubjectID || match.AgentID != grant.AgentID || match.CapabilityID != grant.CapabilityID ||
		match.Environment != grant.Environment || !matchesResource(grant.ResourcePattern, match.Resource) {
		return Grant{}, grantError(ErrGrantMismatch, "call does not match grant identity, capability, environment, or resource")
	}
	if match.CatalogVersion != grant.CatalogVersion {
		return Grant{}, grantError(ErrGrantCatalogStale, "grant catalog version does not match")
	}
	grant.UsedCalls++
	grant.UsedCostCents += match.CostCents
	grant.UpdatedAt = now
	if grant.UsedCalls >= grant.MaxCalls || grant.UsedCostCents >= grant.MaxCostCents {
		grant.Status = StatusExhausted
	}
	if err := updateGrant(ctx, transaction, grant); err != nil {
		return Grant{}, err
	}
	if err := appendEvent(ctx, transaction, grant.ID, "consumed", now, map[string]any{"cost_cents": match.CostCents, "used_calls": grant.UsedCalls}); err != nil {
		return Grant{}, err
	}
	if err := transaction.Commit(); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (s *Store) Validate(ctx context.Context, match Match) (Grant, error) {
	grant, err := s.Get(ctx, match.GrantID)
	if err != nil {
		return Grant{}, err
	}
	if err := validateMatch(grant, match, s.clock().UTC()); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func validateMatch(grant Grant, match Match, now time.Time) error {
	if !grant.ExpiresAt.After(now) {
		return grantError(ErrGrantExpired, "grant has expired")
	}
	if grant.Status == StatusExhausted || grant.UsedCalls >= grant.MaxCalls || grant.UsedCostCents+match.CostCents > grant.MaxCostCents {
		return grantError(ErrGrantExhausted, "grant call or cost budget is exhausted")
	}
	if grant.Status != StatusActive {
		return grantError(ErrGrantInactive, "grant is not active")
	}
	if match.SubjectID != grant.SubjectID || match.AgentID != grant.AgentID || match.CapabilityID != grant.CapabilityID ||
		match.Environment != grant.Environment || !matchesResource(grant.ResourcePattern, match.Resource) {
		return grantError(ErrGrantMismatch, "call does not match grant identity, capability, environment, or resource")
	}
	if match.CatalogVersion != grant.CatalogVersion {
		return grantError(ErrGrantCatalogStale, "grant catalog version does not match")
	}
	return nil
}

func (s *Store) ApplyCatalogChanges(ctx context.Context, grantID, nextVersion string, changes []capability.Change) (Grant, error) {
	grant, err := s.Get(ctx, grantID)
	if err != nil {
		return Grant{}, err
	}
	if grant.Status != StatusActive {
		return Grant{}, grantError(ErrGrantInactive, "catalog update requires an active grant")
	}
	for _, change := range changes {
		if (change.CapabilityID == "" || change.CapabilityID == grant.CapabilityID) &&
			(change.Kind == capability.ChangeBroadening || change.Kind == capability.ChangeBreaking) {
			grant.Status = StatusReviewRequired
			grant.UpdatedAt = s.clock().UTC()
			if err := s.saveWithEvent(ctx, grant, "catalog_review_required", map[string]any{"next_catalog_version": nextVersion}); err != nil {
				return Grant{}, err
			}
			return grant, nil
		}
	}
	grant.CatalogVersion = nextVersion
	grant.UpdatedAt = s.clock().UTC()
	if err := s.saveWithEvent(ctx, grant, "catalog_compatible", map[string]any{"catalog_version": nextVersion}); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (s *Store) Revoke(ctx context.Context, grantID string) error {
	grant, err := s.Get(ctx, grantID)
	if err != nil {
		return err
	}
	grant.Status = StatusRevoked
	grant.UpdatedAt = s.clock().UTC()
	return s.saveWithEvent(ctx, grant, "revoked", map[string]any{})
}

func (s *Store) Get(ctx context.Context, grantID string) (Grant, error) {
	grant, err := getGrant(ctx, s.db.QueryRowContext(ctx, selectGrant+` WHERE id = ?`, grantID))
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, grantError(ErrGrantNotFound, "grant does not exist")
	}
	return grant, err
}

func Packet(grant Grant, item capability.Capability, alternatives []string) ApprovalPacket {
	return ApprovalPacket{
		SchemaVersion: "delegated-gateway.approval/v1", GrantID: grant.ID, Intent: item.Intent,
		SubjectID: grant.SubjectID, AgentID: grant.AgentID, CapabilityID: grant.CapabilityID,
		ResourcePattern: grant.ResourcePattern, Purpose: grant.Purpose, Environment: grant.Environment,
		MaximumCalls: grant.MaxCalls, MaximumCostCents: grant.MaxCostCents,
		SideEffects: string(item.Effect), ExpiresAt: grant.ExpiresAt, Alternatives: append([]string(nil), alternatives...),
	}
}

const selectGrant = `SELECT id, parent_id, subject_id, agent_id, capability_id, resource_pattern,
    purpose, environment, max_calls, used_calls, max_cost_cents, used_cost_cents,
    not_before, expires_at, catalog_version, policy_version, approval_id, status,
    created_at, updated_at FROM delegated_grants`

type scanner interface {
	Scan(...any) error
}

func getGrant(_ context.Context, row scanner) (Grant, error) {
	var grant Grant
	var notBefore, expiresAt, createdAt, updatedAt string
	err := row.Scan(
		&grant.ID, &grant.ParentID, &grant.SubjectID, &grant.AgentID, &grant.CapabilityID, &grant.ResourcePattern,
		&grant.Purpose, &grant.Environment, &grant.MaxCalls, &grant.UsedCalls, &grant.MaxCostCents, &grant.UsedCostCents,
		&notBefore, &expiresAt, &grant.CatalogVersion, &grant.PolicyVersion, &grant.ApprovalID, &grant.Status,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return Grant{}, err
	}
	grant.NotBefore, _ = time.Parse(time.RFC3339Nano, notBefore)
	grant.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	grant.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	grant.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return grant, nil
}

func insertGrant(ctx context.Context, transaction *sql.Tx, grant Grant) error {
	_, err := transaction.ExecContext(ctx, `INSERT INTO delegated_grants (
        id, parent_id, subject_id, agent_id, capability_id, resource_pattern,
        purpose, environment, max_calls, used_calls, max_cost_cents, used_cost_cents,
        not_before, expires_at, catalog_version, policy_version, approval_id, status,
        created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		grant.ID, grant.ParentID, grant.SubjectID, grant.AgentID, grant.CapabilityID, grant.ResourcePattern,
		grant.Purpose, grant.Environment, grant.MaxCalls, grant.UsedCalls, grant.MaxCostCents, grant.UsedCostCents,
		formatTime(grant.NotBefore), formatTime(grant.ExpiresAt), grant.CatalogVersion, grant.PolicyVersion,
		grant.ApprovalID, grant.Status, formatTime(grant.CreatedAt), formatTime(grant.UpdatedAt))
	return err
}

func updateGrant(ctx context.Context, transaction *sql.Tx, grant Grant) error {
	_, err := transaction.ExecContext(ctx, `UPDATE delegated_grants SET parent_id = ?, resource_pattern = ?, max_calls = ?,
        used_calls = ?, max_cost_cents = ?, used_cost_cents = ?, expires_at = ?, catalog_version = ?,
        approval_id = ?, status = ?, updated_at = ? WHERE id = ?`,
		grant.ParentID, grant.ResourcePattern, grant.MaxCalls, grant.UsedCalls, grant.MaxCostCents,
		grant.UsedCostCents, formatTime(grant.ExpiresAt), grant.CatalogVersion, grant.ApprovalID,
		grant.Status, formatTime(grant.UpdatedAt), grant.ID)
	return err
}

func (s *Store) saveWithEvent(ctx context.Context, grant Grant, kind string, details map[string]any) error {
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = transaction.Rollback() }()
	if err := updateGrant(ctx, transaction, grant); err != nil {
		return err
	}
	if err := appendEvent(ctx, transaction, grant.ID, kind, grant.UpdatedAt, details); err != nil {
		return err
	}
	return transaction.Commit()
}

func appendEvent(ctx context.Context, transaction *sql.Tx, grantID, kind string, occurredAt time.Time, details map[string]any) error {
	payload, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = transaction.ExecContext(ctx, `INSERT INTO grant_events (grant_id, kind, occurred_at, details_json) VALUES (?, ?, ?, ?)`,
		grantID, kind, formatTime(occurredAt), string(payload))
	return err
}

func validateRequest(request Request, now time.Time) error {
	if request.ID == "" || request.SubjectID == "" || request.AgentID == "" || request.CapabilityID == "" ||
		request.ResourcePattern == "" || request.Purpose == "" || request.Environment == "" || request.CatalogVersion == "" ||
		request.PolicyVersion == "" || request.MaxCalls < 1 || request.MaxCostCents < 0 || request.NotBefore.After(request.ExpiresAt) || !request.ExpiresAt.After(now) {
		return grantError(ErrInvalidGrant, "grant request fields, budgets, versions, and time window are invalid")
	}
	return nil
}

func resourceNarrower(parent, child string) bool {
	return parent == child || (strings.HasSuffix(parent, "*") && strings.HasPrefix(child, strings.TrimSuffix(parent, "*")))
}

func matchesResource(pattern, resource string) bool {
	return pattern == resource || (strings.HasSuffix(pattern, "*") && strings.HasPrefix(resource, strings.TrimSuffix(pattern, "*")))
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func grantError(code ErrorCode, message string) error {
	return &GrantError{Code: code, Message: message}
}
