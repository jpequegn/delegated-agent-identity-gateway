package evidence

import (
	"context"
	"strings"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
)

type Recorder struct {
	store *Store
}

func NewRecorder(store *Store) *Recorder {
	return &Recorder{store: store}
}

func (r *Recorder) RecordDecision(ctx context.Context, request domain.Request, decision gateway.Decision, credentialID string) error {
	receipts := []Receipt{fromDecision(KindPolicy, request, decision, "", map[string]any{"stage": "policy"})}
	if decision.CredentialMinted {
		receipts = append(receipts, fromDecision(KindMint, request, decision, credentialID, map[string]any{"stage": "mint"}))
	}
	_, err := r.store.AppendBatch(ctx, receipts)
	return err
}

func (r *Recorder) RecordCall(ctx context.Context, request domain.Request, decision gateway.Decision, credentialID string) error {
	_, err := r.store.Append(ctx, fromDecision(KindCall, request, decision, credentialID, map[string]any{"stage": "downstream-boundary"}))
	return err
}

func (r *Recorder) RecordOutcome(ctx context.Context, request domain.Request, decision gateway.Decision, credentialID string, succeeded bool) error {
	outcome := "FAILED"
	if succeeded {
		outcome = "SUCCEEDED"
	}
	receipt := fromDecision(KindOutcome, request, decision, credentialID, map[string]any{"stage": "outcome", "succeeded": succeeded})
	receipt.Outcome = outcome
	_, err := r.store.Append(ctx, receipt)
	return err
}

func fromDecision(kind Kind, request domain.Request, decision gateway.Decision, credentialID string, details map[string]any) Receipt {
	return Receipt{
		Kind: kind, RunID: request.RunID, TraceID: request.TraceID,
		SubjectID: request.Subject.ID, ActorID: request.Actor.ID, Tool: string(request.Tool),
		Outcome: string(decision.Outcome), ReasonCode: decision.ReasonCode, PolicyVersion: decision.PolicyVersion,
		CredentialID: credentialID, CredentialMinted: decision.CredentialMinted,
		Audience: decision.Audience, ResourceDigest: Digest(request.Resource),
		ScopeDigest: Digest(strings.Join(decision.GrantedScopes, "|")), DelegationDigest: decision.DelegationDigest,
		Details: details,
	}
}
