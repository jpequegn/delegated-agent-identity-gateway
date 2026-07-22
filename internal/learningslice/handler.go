package learningslice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/enforcement"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/evidence"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/issuer"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
)

const CallPath = "/capabilities"

type CallParams struct {
	AgentID      string `json:"agent_id"`
	CapabilityID string `json:"capability_id"`
	GrantID      string `json:"grant_id"`
	RunID        string `json:"run_id"`
	Nonce        string `json:"nonce"`
	Resource     string `json:"resource"`
}

type Handler struct {
	runtime *Runtime
	clock   issuer.Clock
}

func (h *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	if request.URL.Path != CallPath || request.Method != http.MethodPost {
		http.Error(writer, "capability calls require POST /capabilities", http.StatusNotFound)
		return
	}
	var rpcRequest struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  CallParams      `json:"params"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rpcRequest); err != nil || rpcRequest.JSONRPC != "2.0" || rpcRequest.Method != "capabilities/call" {
		h.writeError(writer, rpcRequest.ID, -32600, "invalid capability JSON-RPC request", "INVALID_REQUEST")
		return
	}
	result, err := h.authorize(request.Context(), rpcRequest.Params)
	if err != nil {
		h.writeError(writer, rpcRequest.ID, -32602, "synthetic principal or capability is invalid", "INVALID_REQUEST")
		return
	}
	policyReceipt := enforcement.Receipt(result.Decision, h.clock())
	if result.Decision.Outcome != policy.Allow || !result.Decision.CredentialMinted {
		if _, err := h.runtime.Evidence.Append(request.Context(), policyReceipt); err != nil {
			h.writeError(writer, rpcRequest.ID, -32021, "evidence persistence failed", "EVIDENCE_FAILURE")
			return
		}
		h.writeError(writer, rpcRequest.ID, -32020, "capability call was not authorized", result.Decision.ReasonCode)
		return
	}
	mintReceipt := policyReceipt
	mintReceipt.ID = ""
	mintReceipt.Kind = evidence.KindMint
	if _, err := h.runtime.Evidence.AppendBatch(request.Context(), []evidence.Receipt{policyReceipt, mintReceipt}); err != nil {
		h.writeError(writer, rpcRequest.ID, -32021, "evidence persistence failed", "EVIDENCE_FAILURE")
		return
	}
	callReceipt := policyReceipt
	callReceipt.ID = ""
	callReceipt.Kind = evidence.KindCall
	if _, err := h.runtime.Evidence.Append(request.Context(), callReceipt); err != nil {
		h.writeError(writer, rpcRequest.ID, -32021, "evidence persistence failed", "EVIDENCE_FAILURE")
		return
	}
	content, err := h.runtime.Services.Execute(rpcRequest.Params, result)
	outcomeReceipt := policyReceipt
	outcomeReceipt.ID = ""
	outcomeReceipt.Kind = evidence.KindOutcome
	outcomeReceipt.Outcome = "SUCCEEDED"
	if err != nil {
		outcomeReceipt.Outcome = "FAILED"
	}
	if _, evidenceErr := h.runtime.Evidence.Append(request.Context(), outcomeReceipt); evidenceErr != nil {
		h.writeError(writer, rpcRequest.ID, -32021, "evidence persistence failed", "EVIDENCE_FAILURE")
		return
	}
	if err != nil {
		h.writeError(writer, rpcRequest.ID, -32022, "synthetic downstream failed", "DOWNSTREAM_FAILURE")
		return
	}
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"jsonrpc": "2.0", "id": rpcRequest.ID,
		"result": map[string]any{"content": content, "decision": result.Decision},
	})
}

func (h *Handler) authorize(ctx context.Context, params CallParams) (enforcement.Result, error) {
	agent, ok := h.runtime.Agents[params.AgentID]
	if !ok {
		return enforcement.Result{}, errors.New("unknown synthetic agent")
	}
	key, err := h.runtime.AgentKey(params.AgentID)
	if err != nil {
		return enforcement.Result{}, err
	}
	proposal, err := principal.SignProposal(principal.ActionProposal{
		AgentID: agent.ID, OwnerID: agent.OwnerID, HostID: agent.HostID,
		RunID: params.RunID, Nonce: params.Nonce, IssuedAt: h.clock(), CapabilityID: params.CapabilityID,
		Resource: params.Resource, CatalogVersion: h.runtime.Catalog.Version, KeyVersion: agent.KeyVersion,
	}, key)
	if err != nil {
		return enforcement.Result{}, err
	}
	allCapabilities := make([]string, 0, len(h.runtime.Catalog.Capabilities))
	allScopes := make([]string, 0, len(h.runtime.Catalog.Capabilities))
	for _, item := range h.runtime.Catalog.Capabilities {
		allCapabilities = append(allCapabilities, item.ID)
		for _, scope := range item.Scopes {
			if !slices.Contains(allScopes, scope) {
				allScopes = append(allScopes, scope)
			}
		}
	}
	return h.runtime.Gateway.Authorize(ctx, enforcement.Call{
		Proposal: proposal, ExpectedRunID: params.RunID, GrantID: params.GrantID,
		UserCapabilities: allCapabilities, Environment: "development", CostCents: 1,
		SubjectAssertion: issuer.Assertion{ID: agent.OwnerID, Tenant: "acme", ExpiresAt: h.clock().Add(time.Hour), Scopes: allScopes},
		ActorAssertion:   issuer.Assertion{ID: agent.ID, Tenant: "acme", ExpiresAt: h.clock().Add(time.Hour), AuthorizedSubjects: []string{agent.OwnerID}},
	}), nil
}

func (h *Handler) writeError(writer http.ResponseWriter, id json.RawMessage, code int, message, reason string) {
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message, "data": map[string]any{"reason_code": reason}},
	})
}
