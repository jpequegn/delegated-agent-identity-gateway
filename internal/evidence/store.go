package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

type Kind string

const (
	KindPolicy  Kind = "policy"
	KindMint    Kind = "mint"
	KindCall    Kind = "call"
	KindOutcome Kind = "outcome"
)

type Receipt struct {
	Sequence          int64          `json:"sequence"`
	ID                string         `json:"id"`
	OccurredAt        time.Time      `json:"occurred_at"`
	Kind              Kind           `json:"kind"`
	RunID             string         `json:"run_id"`
	TraceID           string         `json:"trace_id"`
	SubjectID         string         `json:"subject_id"`
	ActorID           string         `json:"actor_id"`
	HostID            string         `json:"host_id,omitempty"`
	GrantID           string         `json:"grant_id,omitempty"`
	CapabilityID      string         `json:"capability_id,omitempty"`
	CatalogVersion    string         `json:"catalog_version,omitempty"`
	Tool              string         `json:"tool"`
	Outcome           string         `json:"outcome,omitempty"`
	ReasonCode        string         `json:"reason_code,omitempty"`
	PolicyVersion     string         `json:"policy_version,omitempty"`
	CredentialID      string         `json:"credential_id,omitempty"`
	CredentialMinted  bool           `json:"credential_minted"`
	Audience          string         `json:"audience,omitempty"`
	ResourceDigest    string         `json:"resource_digest,omitempty"`
	ScopeDigest       string         `json:"scope_digest,omitempty"`
	DelegationDigest  string         `json:"delegation_digest,omitempty"`
	EvidenceReference string         `json:"evidence_reference"`
	Details           map[string]any `json:"details,omitempty"`
}

type Store struct {
	db     *sql.DB
	clock  func() time.Time
	serial atomic.Uint64
}

func Open(dataSourceName string, clock func() time.Time) (*Store, error) {
	if dataSourceName == "" || clock == nil {
		return nil, errors.New("evidence store requires a data source and clock")
	}
	database, err := sql.Open("sqlite", dataSourceName)
	if err != nil {
		return nil, fmt.Errorf("open evidence store: %w", err)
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
		`CREATE TABLE IF NOT EXISTS receipts (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            occurred_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            run_id TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            host_id TEXT NOT NULL DEFAULT '',
            grant_id TEXT NOT NULL DEFAULT '',
            capability_id TEXT NOT NULL DEFAULT '',
            catalog_version TEXT NOT NULL DEFAULT '',
            tool TEXT NOT NULL,
            outcome TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            credential_id TEXT NOT NULL,
            credential_minted INTEGER NOT NULL,
            audience TEXT NOT NULL,
            resource_digest TEXT NOT NULL,
            scope_digest TEXT NOT NULL,
            delegation_digest TEXT NOT NULL,
            evidence_reference TEXT NOT NULL,
            details_json TEXT NOT NULL
        )`,
		`CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END`,
		`CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize evidence store: %w", err)
		}
	}
	for _, column := range []string{
		"host_id TEXT NOT NULL DEFAULT ''",
		"grant_id TEXT NOT NULL DEFAULT ''",
		"capability_id TEXT NOT NULL DEFAULT ''",
		"catalog_version TEXT NOT NULL DEFAULT ''",
	} {
		if _, err := s.db.Exec("ALTER TABLE receipts ADD COLUMN " + column); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("migrate evidence store: %w", err)
		}
	}
	return nil
}

func (s *Store) Append(ctx context.Context, receipt Receipt) (Receipt, error) {
	receipts, err := s.AppendBatch(ctx, []Receipt{receipt})
	if err != nil {
		return Receipt{}, err
	}
	return receipts[0], nil
}

func (s *Store) AppendBatch(ctx context.Context, receipts []Receipt) ([]Receipt, error) {
	if len(receipts) == 0 {
		return nil, errors.New("at least one receipt is required")
	}
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin receipt transaction: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	stored := make([]Receipt, 0, len(receipts))
	for _, receipt := range receipts {
		receipt, err = s.prepare(receipt)
		if err != nil {
			return nil, err
		}
		details, err := json.Marshal(receipt.Details)
		if err != nil {
			return nil, fmt.Errorf("encode receipt details: %w", err)
		}
		result, err := transaction.ExecContext(ctx, `INSERT INTO receipts (
			id, occurred_at, kind, run_id, trace_id, subject_id, actor_id,
			host_id, grant_id, capability_id, catalog_version, tool,
			outcome, reason_code, policy_version, credential_id, credential_minted,
			audience, resource_digest, scope_digest, delegation_digest,
			evidence_reference, details_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			receipt.ID, receipt.OccurredAt.UTC().Format(time.RFC3339Nano), receipt.Kind,
			receipt.RunID, receipt.TraceID, receipt.SubjectID, receipt.ActorID,
			receipt.HostID, receipt.GrantID, receipt.CapabilityID, receipt.CatalogVersion, receipt.Tool,
			receipt.Outcome, receipt.ReasonCode, receipt.PolicyVersion, receipt.CredentialID,
			receipt.CredentialMinted, receipt.Audience, receipt.ResourceDigest,
			receipt.ScopeDigest, receipt.DelegationDigest, receipt.EvidenceReference, string(details))
		if err != nil {
			return nil, fmt.Errorf("append receipt: %w", err)
		}
		receipt.Sequence, err = result.LastInsertId()
		if err != nil {
			return nil, fmt.Errorf("read receipt sequence: %w", err)
		}
		stored = append(stored, receipt)
	}
	if err := transaction.Commit(); err != nil {
		return nil, fmt.Errorf("commit receipts: %w", err)
	}
	return stored, nil
}

func (s *Store) ListRun(ctx context.Context, runID string) ([]Receipt, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT sequence, id, occurred_at, kind, run_id, trace_id,
		subject_id, actor_id, host_id, grant_id, capability_id, catalog_version,
		tool, outcome, reason_code, policy_version,
        credential_id, credential_minted, audience, resource_digest, scope_digest,
        delegation_digest, evidence_reference, details_json
        FROM receipts WHERE run_id = ? ORDER BY sequence`, runID)
	if err != nil {
		return nil, fmt.Errorf("list receipts: %w", err)
	}
	defer rows.Close()
	var receipts []Receipt
	for rows.Next() {
		var receipt Receipt
		var occurredAt string
		var details string
		if err := rows.Scan(
			&receipt.Sequence, &receipt.ID, &occurredAt, &receipt.Kind, &receipt.RunID, &receipt.TraceID,
			&receipt.SubjectID, &receipt.ActorID, &receipt.HostID, &receipt.GrantID,
			&receipt.CapabilityID, &receipt.CatalogVersion, &receipt.Tool, &receipt.Outcome, &receipt.ReasonCode,
			&receipt.PolicyVersion, &receipt.CredentialID, &receipt.CredentialMinted, &receipt.Audience,
			&receipt.ResourceDigest, &receipt.ScopeDigest, &receipt.DelegationDigest,
			&receipt.EvidenceReference, &details,
		); err != nil {
			return nil, fmt.Errorf("scan receipt: %w", err)
		}
		receipt.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse receipt time: %w", err)
		}
		if err := json.Unmarshal([]byte(details), &receipt.Details); err != nil {
			return nil, fmt.Errorf("decode receipt details: %w", err)
		}
		receipts = append(receipts, receipt)
	}
	return receipts, rows.Err()
}

func (s *Store) prepare(receipt Receipt) (Receipt, error) {
	if receipt.Kind != KindPolicy && receipt.Kind != KindMint && receipt.Kind != KindCall && receipt.Kind != KindOutcome {
		return Receipt{}, errors.New("unsupported receipt kind")
	}
	if receipt.RunID == "" || receipt.TraceID == "" || receipt.SubjectID == "" || receipt.ActorID == "" || receipt.Tool == "" {
		return Receipt{}, errors.New("receipt attribution fields are required")
	}
	if receipt.OccurredAt.IsZero() {
		receipt.OccurredAt = s.clock().UTC()
	}
	if receipt.ID == "" {
		receipt.ID = fmt.Sprintf("receipt-%d-%d", receipt.OccurredAt.UnixNano(), s.serial.Add(1))
	}
	if receipt.EvidenceReference == "" {
		receipt.EvidenceReference = digest(receipt.ID)
	}
	receipt.Details = Sanitize(receipt.Details)
	return receipt, nil
}

func Digest(value string) string {
	return digest(value)
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func Sanitize(details map[string]any) map[string]any {
	if details == nil {
		return map[string]any{}
	}
	result := make(map[string]any, len(details))
	for key, value := range details {
		lower := strings.ToLower(key)
		if sensitiveKey(lower) {
			result[key] = "[REDACTED]"
			continue
		}
		result[key] = sanitizeValue(value)
	}
	return result
}

func sensitiveKey(key string) bool {
	for _, fragment := range []string{"token", "secret", "password", "authorization", "credential", "private", "payload"} {
		if strings.Contains(key, fragment) {
			return true
		}
	}
	return false
}

func sanitizeValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return Sanitize(typed)
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = sanitizeValue(item)
		}
		return result
	case string:
		if strings.HasPrefix(typed, "Bearer ") || (strings.HasPrefix(typed, "eyJ") && strings.Count(typed, ".") == 2) {
			return "[REDACTED]"
		}
		return typed
	default:
		return value
	}
}
