package principal

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Status string
type ErrorCode string

const (
	StatusActive      Status = "active"
	StatusSuspended   Status = "suspended"
	StatusCompromised Status = "compromised"
	StatusRevoked     Status = "revoked"

	ErrInvalidPrincipal  ErrorCode = "INVALID_AGENT_PRINCIPAL"
	ErrUnknownPrincipal  ErrorCode = "UNKNOWN_AGENT_PRINCIPAL"
	ErrInactivePrincipal ErrorCode = "INACTIVE_AGENT_PRINCIPAL"
	ErrExpiredPrincipal  ErrorCode = "EXPIRED_AGENT_PRINCIPAL"
	ErrProposalMismatch  ErrorCode = "ACTION_PROPOSAL_MISMATCH"
	ErrInvalidSignature  ErrorCode = "INVALID_AGENT_SIGNATURE"
	ErrStaleProposal     ErrorCode = "STALE_ACTION_PROPOSAL"
	ErrNonceReplay       ErrorCode = "ACTION_NONCE_REPLAY"
)

type PrincipalError struct {
	Code    ErrorCode
	Message string
}

func (e *PrincipalError) Error() string {
	return string(e.Code) + ": " + e.Message
}

type Agent struct {
	ID                    string    `json:"id"`
	OwnerID               string    `json:"owner_id"`
	HostID                string    `json:"host_id"`
	PublicKey             []byte    `json:"public_key"`
	KeyVersion            int       `json:"key_version"`
	Status                Status    `json:"status"`
	PermittedEnvironments []string  `json:"permitted_environments"`
	DataClasses           []string  `json:"data_classes"`
	MaxAutonomyTier       int       `json:"max_autonomy_tier"`
	CreatedAt             time.Time `json:"created_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type Registration struct {
	ID                    string
	OwnerID               string
	HostID                string
	PublicKey             ed25519.PublicKey
	PermittedEnvironments []string
	DataClasses           []string
	MaxAutonomyTier       int
	ExpiresAt             time.Time
}

type LifecycleEvent struct {
	Sequence   int64          `json:"sequence"`
	AgentID    string         `json:"agent_id"`
	Kind       string         `json:"kind"`
	KeyVersion int            `json:"key_version"`
	OccurredAt time.Time      `json:"occurred_at"`
	Details    map[string]any `json:"details"`
}

type Registry struct {
	db    *sql.DB
	clock func() time.Time
}

func Open(dataSourceName string, clock func() time.Time) (*Registry, error) {
	if dataSourceName == "" || clock == nil {
		return nil, errors.New("principal registry requires a data source and clock")
	}
	database, err := sql.Open("sqlite", dataSourceName)
	if err != nil {
		return nil, fmt.Errorf("open principal registry: %w", err)
	}
	database.SetMaxOpenConns(1)
	registry := &Registry{db: database, clock: clock}
	if err := registry.initialize(); err != nil {
		_ = database.Close()
		return nil, err
	}
	return registry, nil
}

func (r *Registry) Close() error {
	return r.db.Close()
}

func (r *Registry) initialize() error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS agent_principals (
            id TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL,
            host_id TEXT NOT NULL,
            public_key BLOB NOT NULL,
            key_version INTEGER NOT NULL,
            status TEXT NOT NULL,
            permitted_environments_json TEXT NOT NULL,
            data_classes_json TEXT NOT NULL,
            max_autonomy_tier INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )`,
		`CREATE TABLE IF NOT EXISTS agent_nonces (
            agent_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            PRIMARY KEY (agent_id, nonce),
            FOREIGN KEY (agent_id) REFERENCES agent_principals(id)
        )`,
		`CREATE TABLE IF NOT EXISTS agent_lifecycle_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            key_version INTEGER NOT NULL,
            occurred_at TEXT NOT NULL,
            details_json TEXT NOT NULL
        )`,
		`CREATE TRIGGER IF NOT EXISTS agent_events_no_update BEFORE UPDATE ON agent_lifecycle_events BEGIN SELECT RAISE(ABORT, 'agent events are append-only'); END`,
		`CREATE TRIGGER IF NOT EXISTS agent_events_no_delete BEFORE DELETE ON agent_lifecycle_events BEGIN SELECT RAISE(ABORT, 'agent events are append-only'); END`,
	}
	for _, statement := range statements {
		if _, err := r.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize principal registry: %w", err)
		}
	}
	return nil
}

func (r *Registry) Register(ctx context.Context, registration Registration) (Agent, error) {
	if registration.ID == "" || registration.OwnerID == "" || registration.HostID == "" ||
		len(registration.PublicKey) != ed25519.PublicKeySize || !registration.ExpiresAt.After(r.clock()) {
		return Agent{}, principalError(ErrInvalidPrincipal, "agent identity, public key, and future expiry are required")
	}
	now := r.clock().UTC()
	agent := Agent{
		ID: registration.ID, OwnerID: registration.OwnerID, HostID: registration.HostID,
		PublicKey: append([]byte(nil), registration.PublicKey...), KeyVersion: 1, Status: StatusActive,
		PermittedEnvironments: append([]string(nil), registration.PermittedEnvironments...),
		DataClasses:           append([]string(nil), registration.DataClasses...), MaxAutonomyTier: registration.MaxAutonomyTier,
		CreatedAt: now, ExpiresAt: registration.ExpiresAt.UTC(), UpdatedAt: now,
	}
	transaction, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return Agent{}, err
	}
	defer func() { _ = transaction.Rollback() }()
	environments, _ := json.Marshal(agent.PermittedEnvironments)
	dataClasses, _ := json.Marshal(agent.DataClasses)
	_, err = transaction.ExecContext(ctx, `INSERT INTO agent_principals (
        id, owner_id, host_id, public_key, key_version, status,
        permitted_environments_json, data_classes_json, max_autonomy_tier,
        created_at, expires_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, agent.OwnerID, agent.HostID, agent.PublicKey, agent.KeyVersion, agent.Status,
		string(environments), string(dataClasses), agent.MaxAutonomyTier,
		formatTime(agent.CreatedAt), formatTime(agent.ExpiresAt), formatTime(agent.UpdatedAt))
	if err != nil {
		return Agent{}, fmt.Errorf("register agent: %w", err)
	}
	if err := appendEvent(ctx, transaction, agent.ID, "registered", agent.KeyVersion, now, map[string]any{"owner_id": agent.OwnerID, "host_id": agent.HostID}); err != nil {
		return Agent{}, err
	}
	if err := transaction.Commit(); err != nil {
		return Agent{}, err
	}
	return agent, nil
}

func (r *Registry) Get(ctx context.Context, agentID string) (Agent, error) {
	row := r.db.QueryRowContext(ctx, `SELECT id, owner_id, host_id, public_key, key_version, status,
        permitted_environments_json, data_classes_json, max_autonomy_tier,
        created_at, expires_at, updated_at FROM agent_principals WHERE id = ?`, agentID)
	var agent Agent
	var environments, dataClasses, createdAt, expiresAt, updatedAt string
	if err := row.Scan(
		&agent.ID, &agent.OwnerID, &agent.HostID, &agent.PublicKey, &agent.KeyVersion, &agent.Status,
		&environments, &dataClasses, &agent.MaxAutonomyTier, &createdAt, &expiresAt, &updatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Agent{}, principalError(ErrUnknownPrincipal, "agent is not registered")
		}
		return Agent{}, err
	}
	if err := json.Unmarshal([]byte(environments), &agent.PermittedEnvironments); err != nil {
		return Agent{}, err
	}
	if err := json.Unmarshal([]byte(dataClasses), &agent.DataClasses); err != nil {
		return Agent{}, err
	}
	agent.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	agent.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	agent.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return agent, nil
}

func (r *Registry) Rotate(ctx context.Context, agentID string, publicKey ed25519.PublicKey) (Agent, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Agent{}, principalError(ErrInvalidPrincipal, "new public key is invalid")
	}
	agent, err := r.Get(ctx, agentID)
	if err != nil {
		return Agent{}, err
	}
	if agent.Status == StatusRevoked || agent.Status == StatusCompromised {
		return Agent{}, principalError(ErrInactivePrincipal, "revoked or compromised agent cannot rotate")
	}
	agent.KeyVersion++
	agent.PublicKey = append([]byte(nil), publicKey...)
	agent.Status = StatusActive
	agent.UpdatedAt = r.clock().UTC()
	transaction, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return Agent{}, err
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(ctx, `UPDATE agent_principals SET public_key = ?, key_version = ?, status = ?, updated_at = ? WHERE id = ?`,
		agent.PublicKey, agent.KeyVersion, agent.Status, formatTime(agent.UpdatedAt), agent.ID); err != nil {
		return Agent{}, err
	}
	if err := appendEvent(ctx, transaction, agent.ID, "key_rotated", agent.KeyVersion, agent.UpdatedAt, map[string]any{}); err != nil {
		return Agent{}, err
	}
	if err := transaction.Commit(); err != nil {
		return Agent{}, err
	}
	return agent, nil
}

func (r *Registry) Suspend(ctx context.Context, agentID string) error {
	return r.transition(ctx, agentID, StatusSuspended, "suspended")
}

func (r *Registry) Compromise(ctx context.Context, agentID string) error {
	return r.transition(ctx, agentID, StatusCompromised, "compromised")
}

func (r *Registry) Revoke(ctx context.Context, agentID string) error {
	return r.transition(ctx, agentID, StatusRevoked, "revoked")
}

func (r *Registry) transition(ctx context.Context, agentID string, status Status, kind string) error {
	agent, err := r.Get(ctx, agentID)
	if err != nil {
		return err
	}
	now := r.clock().UTC()
	transaction, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(ctx, `UPDATE agent_principals SET status = ?, updated_at = ? WHERE id = ?`, status, formatTime(now), agentID); err != nil {
		return err
	}
	if err := appendEvent(ctx, transaction, agentID, kind, agent.KeyVersion, now, map[string]any{}); err != nil {
		return err
	}
	return transaction.Commit()
}

func (r *Registry) Events(ctx context.Context, agentID string) ([]LifecycleEvent, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT sequence, agent_id, kind, key_version, occurred_at, details_json
        FROM agent_lifecycle_events WHERE agent_id = ? ORDER BY sequence`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []LifecycleEvent
	for rows.Next() {
		var event LifecycleEvent
		var occurredAt, details string
		if err := rows.Scan(&event.Sequence, &event.AgentID, &event.Kind, &event.KeyVersion, &occurredAt, &details); err != nil {
			return nil, err
		}
		event.OccurredAt, _ = time.Parse(time.RFC3339Nano, occurredAt)
		if err := json.Unmarshal([]byte(details), &event.Details); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func appendEvent(ctx context.Context, transaction *sql.Tx, agentID, kind string, keyVersion int, now time.Time, details map[string]any) error {
	payload, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = transaction.ExecContext(ctx, `INSERT INTO agent_lifecycle_events (agent_id, kind, key_version, occurred_at, details_json) VALUES (?, ?, ?, ?, ?)`,
		agentID, kind, keyVersion, formatTime(now), string(payload))
	return err
}

type ActionProposal struct {
	AgentID        string    `json:"agent_id"`
	OwnerID        string    `json:"owner_id"`
	HostID         string    `json:"host_id"`
	RunID          string    `json:"run_id"`
	Nonce          string    `json:"nonce"`
	IssuedAt       time.Time `json:"issued_at"`
	CapabilityID   string    `json:"capability_id"`
	Resource       string    `json:"resource"`
	CatalogVersion string    `json:"catalog_version"`
	KeyVersion     int       `json:"key_version"`
	Signature      string    `json:"signature,omitempty"`
}

func SignProposal(proposal ActionProposal, privateKey ed25519.PrivateKey) (ActionProposal, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return ActionProposal{}, principalError(ErrInvalidSignature, "proposal signing key is invalid")
	}
	proposal.Signature = ""
	payload, err := json.Marshal(proposal)
	if err != nil {
		return ActionProposal{}, err
	}
	proposal.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
	return proposal, nil
}

func (r *Registry) VerifyAndConsume(ctx context.Context, proposal ActionProposal, expectedRunID string) (Agent, error) {
	if proposal.AgentID == "" || proposal.OwnerID == "" || proposal.HostID == "" || proposal.RunID == "" ||
		proposal.Nonce == "" || proposal.CapabilityID == "" || proposal.Resource == "" || proposal.CatalogVersion == "" {
		return Agent{}, principalError(ErrProposalMismatch, "proposal bindings are incomplete")
	}
	agent, err := r.Get(ctx, proposal.AgentID)
	if err != nil {
		return Agent{}, err
	}
	if agent.Status != StatusActive {
		return Agent{}, principalError(ErrInactivePrincipal, "agent is not active")
	}
	now := r.clock().UTC()
	if !agent.ExpiresAt.After(now) {
		return Agent{}, principalError(ErrExpiredPrincipal, "agent principal has expired")
	}
	if proposal.OwnerID != agent.OwnerID || proposal.HostID != agent.HostID || proposal.RunID != expectedRunID || proposal.KeyVersion != agent.KeyVersion {
		return Agent{}, principalError(ErrProposalMismatch, "proposal identity, run, host, owner, or key version does not match")
	}
	if proposal.IssuedAt.Before(now.Add(-2*time.Minute)) || proposal.IssuedAt.After(now.Add(30*time.Second)) {
		return Agent{}, principalError(ErrStaleProposal, "proposal timestamp is outside the verification window")
	}
	signature, err := base64.RawURLEncoding.DecodeString(proposal.Signature)
	if err != nil {
		return Agent{}, principalError(ErrInvalidSignature, "proposal signature is malformed")
	}
	proposal.Signature = ""
	payload, _ := json.Marshal(proposal)
	if !ed25519.Verify(ed25519.PublicKey(agent.PublicKey), payload, signature) {
		return Agent{}, principalError(ErrInvalidSignature, "proposal signature verification failed")
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO agent_nonces (agent_id, nonce, observed_at) VALUES (?, ?, ?)`, agent.ID, proposal.Nonce, formatTime(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return Agent{}, principalError(ErrNonceReplay, "proposal nonce has already been consumed")
		}
		return Agent{}, err
	}
	return agent, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func principalError(code ErrorCode, message string) error {
	return &PrincipalError{Code: code, Message: message}
}
