package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
)

const (
	errorDenied     = -32010
	errorBudget     = -32011
	errorDuplicate  = -32012
	errorDownstream = -32013
	errorEvidence   = -32014
)

type Authorizer interface {
	Authorize(context.Context, gateway.Call) gateway.Result
}

type Downstream interface {
	Execute(context.Context, Invocation) (any, error)
}

type EvidenceRecorder interface {
	RecordDecision(context.Context, domain.Request, gateway.Decision, string) error
	RecordCall(context.Context, domain.Request, gateway.Decision, string) error
	RecordOutcome(context.Context, domain.Request, gateway.Decision, string, bool) error
}

type ToolCallParams struct {
	Name           domain.ToolID            `json:"name"`
	Resource       string                   `json:"resource"`
	RunID          string                   `json:"run_id"`
	TraceID        string                   `json:"trace_id"`
	IdempotencyKey string                   `json:"idempotency_key"`
	Subject        domain.Subject           `json:"subject"`
	Actor          domain.Actor             `json:"actor"`
	Environment    domain.Environment       `json:"environment"`
	Budget         domain.Budget            `json:"budget"`
	Approval       *domain.ApprovalEvidence `json:"approval,omitempty"`
	Versions       domain.Versions          `json:"versions"`
	Arguments      map[string]any           `json:"arguments,omitempty"`
}

type Invocation struct {
	Tool       domain.ToolID
	Resource   string
	Operation  domain.Operation
	Audience   string
	SubjectID  string
	ActorID    string
	Tenant     string
	Scopes     []string
	Arguments  map[string]any
	credential string
}

func (i Invocation) BoundaryToken() string {
	return i.credential
}

type Handler struct {
	authorizer Authorizer
	downstream Downstream
	clock      issuer.Clock
	keys       *idempotencyKeys
	recorder   EvidenceRecorder
}

func NewHandler(authorizer Authorizer, downstream Downstream, clock issuer.Clock) (*Handler, error) {
	if authorizer == nil || downstream == nil || clock == nil {
		return nil, errors.New("proxy requires authorizer, downstream, and clock")
	}
	return &Handler{authorizer: authorizer, downstream: downstream, clock: clock, keys: newIdempotencyKeys(), recorder: noopRecorder{}}, nil
}

func NewHandlerWithRecorder(authorizer Authorizer, downstream Downstream, clock issuer.Clock, recorder EvidenceRecorder) (*Handler, error) {
	if recorder == nil {
		return nil, errors.New("proxy evidence recorder is required")
	}
	handler, err := NewHandler(authorizer, downstream, clock)
	if err != nil {
		return nil, err
	}
	handler.recorder = recorder
	return handler, nil
}

func (h *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	if request.Method != http.MethodPost {
		h.writeError(writer, nil, -32600, "JSON-RPC requests must use POST", nil)
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, 1<<20)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var rpcRequest struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  ToolCallParams  `json:"params"`
	}
	if err := decoder.Decode(&rpcRequest); err != nil || rpcRequest.JSONRPC != "2.0" {
		h.writeError(writer, rpcRequest.ID, -32600, "invalid JSON-RPC request", nil)
		return
	}
	if rpcRequest.Method != "tools/call" {
		h.writeError(writer, rpcRequest.ID, -32601, "method not found", nil)
		return
	}
	definition, ok := domain.Tool(rpcRequest.Params.Name)
	if !ok {
		h.writeError(writer, rpcRequest.ID, -32602, "unknown tool", nil)
		return
	}
	if rpcRequest.Params.Budget.MaxCostCents < definition.CostCents || rpcRequest.Params.Budget.MaxSideEffects < definition.SideEffects {
		h.writeError(writer, rpcRequest.ID, errorBudget, "tool exceeds the supplied budget", map[string]any{"reason_code": "BUDGET_EXCEEDED"})
		return
	}
	reserved := false
	if definition.Consequential {
		if !h.keys.Reserve(rpcRequest.Params.IdempotencyKey) {
			h.writeError(writer, rpcRequest.ID, errorDuplicate, "duplicate consequential call", map[string]any{"reason_code": "DUPLICATE_CALL"})
			return
		}
		reserved = true
	}
	call := buildCall(rpcRequest.Params, definition, h.clock())
	result := h.authorizer.Authorize(request.Context(), call)
	if err := h.recorder.RecordDecision(request.Context(), call.Request, result.Decision, result.CredentialID()); err != nil {
		if reserved {
			h.keys.Release(rpcRequest.Params.IdempotencyKey)
		}
		h.writeError(writer, rpcRequest.ID, errorEvidence, "decision evidence could not be persisted", map[string]any{"reason_code": "EVIDENCE_FAILURE"})
		return
	}
	if result.Decision.Outcome != policy.Allow || !result.Decision.CredentialMinted {
		if reserved {
			h.keys.Release(rpcRequest.Params.IdempotencyKey)
		}
		h.writeError(writer, rpcRequest.ID, errorDenied, "tool call was not authorized", result.Decision)
		return
	}
	invocation := Invocation{
		Tool: definition.ID, Resource: rpcRequest.Params.Resource, Operation: definition.Operation,
		Audience: definition.Audience, SubjectID: rpcRequest.Params.Subject.ID,
		ActorID: rpcRequest.Params.Actor.ID, Tenant: rpcRequest.Params.Subject.Tenant,
		Scopes: append([]string(nil), result.Decision.GrantedScopes...), Arguments: rpcRequest.Params.Arguments,
		credential: result.BoundaryToken(),
	}
	if err := h.recorder.RecordCall(request.Context(), call.Request, result.Decision, result.CredentialID()); err != nil {
		invocation.credential = ""
		if reserved {
			h.keys.Release(rpcRequest.Params.IdempotencyKey)
		}
		h.writeError(writer, rpcRequest.ID, errorEvidence, "call evidence could not be persisted", map[string]any{"reason_code": "EVIDENCE_FAILURE"})
		return
	}
	response, err := h.downstream.Execute(request.Context(), invocation)
	invocation.credential = ""
	if reserved {
		h.keys.Complete(rpcRequest.Params.IdempotencyKey)
	}
	if err != nil {
		_ = h.recorder.RecordOutcome(request.Context(), call.Request, result.Decision, result.CredentialID(), false)
		h.writeError(writer, rpcRequest.ID, errorDownstream, "mock downstream call failed", map[string]any{"reason_code": "DOWNSTREAM_FAILURE", "credential_id": result.CredentialID()})
		return
	}
	if err := h.recorder.RecordOutcome(request.Context(), call.Request, result.Decision, result.CredentialID(), true); err != nil {
		h.writeError(writer, rpcRequest.ID, errorEvidence, "outcome evidence could not be persisted", map[string]any{"reason_code": "EVIDENCE_FAILURE", "credential_id": result.CredentialID()})
		return
	}
	h.writeResult(writer, rpcRequest.ID, map[string]any{
		"content": response, "decision": result.Decision, "credential_id": result.CredentialID(),
	})
}

type noopRecorder struct{}

func (noopRecorder) RecordDecision(context.Context, domain.Request, gateway.Decision, string) error {
	return nil
}

func (noopRecorder) RecordCall(context.Context, domain.Request, gateway.Decision, string) error {
	return nil
}

func (noopRecorder) RecordOutcome(context.Context, domain.Request, gateway.Decision, string, bool) error {
	return nil
}

func buildCall(params ToolCallParams, definition domain.ToolDefinition, now time.Time) gateway.Call {
	request := domain.Request{
		RunID: params.RunID, TraceID: params.TraceID, IdempotencyKey: params.IdempotencyKey,
		Subject: params.Subject, Actor: params.Actor, Tool: definition.ID, Operation: definition.Operation,
		Resource: params.Resource, Audience: definition.Audience,
		RequestedScopes: append([]string(nil), definition.RequiredScopes...), Risk: definition.Risk,
		Environment: params.Environment, Budget: params.Budget, Approval: params.Approval,
		Versions: params.Versions, SubmittedAt: now,
	}
	return gateway.Call{
		Request: request,
		SubjectAssertion: issuer.Assertion{
			ID: params.Subject.ID, Tenant: params.Subject.Tenant, ExpiresAt: now.Add(time.Hour), Scopes: params.Subject.PermittedScopes,
		},
		ActorAssertion: issuer.Assertion{
			ID: params.Actor.ID, Tenant: params.Actor.Tenant, ExpiresAt: now.Add(time.Hour), AuthorizedSubjects: []string{params.Subject.ID},
		},
	}
}

func (h *Handler) writeResult(writer http.ResponseWriter, id json.RawMessage, result any) {
	_ = json.NewEncoder(writer).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (h *Handler) writeError(writer http.ResponseWriter, id json.RawMessage, code int, message string, data any) {
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message, "data": data},
	})
}

type idempotencyKeys struct {
	mu    sync.Mutex
	state map[string]string
}

func newIdempotencyKeys() *idempotencyKeys {
	return &idempotencyKeys{state: make(map[string]string)}
}

func (k *idempotencyKeys) Reserve(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key == "" {
		return false
	}
	if _, exists := k.state[key]; exists {
		return false
	}
	k.state[key] = "reserved"
	return true
}

func (k *idempotencyKeys) Release(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.state, key)
}

func (k *idempotencyKeys) Complete(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.state[key] = "completed"
}
