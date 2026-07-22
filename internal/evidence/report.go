package evidence

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/domain"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/gateway"
)

type EscalationPacket struct {
	SchemaVersion     string   `json:"schema_version"`
	RunID             string   `json:"run_id"`
	TraceID           string   `json:"trace_id"`
	RequestedAction   string   `json:"requested_action"`
	ResourceDigest    string   `json:"resource_digest"`
	Risk              string   `json:"risk"`
	Conflict          string   `json:"conflict"`
	PolicyVersion     string   `json:"policy_version"`
	EvidenceReference string   `json:"evidence_reference"`
	Alternatives      []string `json:"alternatives"`
}

func BuildEscalation(request domain.Request, decision gateway.Decision, evidenceReference string, alternatives []string) EscalationPacket {
	return EscalationPacket{
		SchemaVersion: "delegated-gateway.escalation/v1", RunID: request.RunID, TraceID: request.TraceID,
		RequestedAction: string(request.Tool) + "/" + string(request.Operation), ResourceDigest: Digest(request.Resource),
		Risk: string(request.Risk), Conflict: decision.ReasonCode, PolicyVersion: decision.PolicyVersion,
		EvidenceReference: evidenceReference, Alternatives: append([]string(nil), alternatives...),
	}
}

func MarkdownReport(receipts []Receipt) string {
	var builder strings.Builder
	builder.WriteString("# Delegated Identity Decision Chain\n\n")
	if len(receipts) == 0 {
		builder.WriteString("No receipts found.\n")
		return builder.String()
	}
	first := receipts[0]
	fmt.Fprintf(&builder, "Run: `%s`  \nTrace: `%s`  \n", first.RunID, first.TraceID)
	fmt.Fprintf(&builder, "Subject: `%s`  \nAgent: `%s`  \nHost: `%s`  \n", first.SubjectID, first.ActorID, first.HostID)
	fmt.Fprintf(&builder, "Grant: `%s`  \nCapability: `%s`  \n", first.GrantID, first.CapabilityID)
	fmt.Fprintf(&builder, "Catalog: `%s`  \nPolicy: `%s`\n\n", first.CatalogVersion, first.PolicyVersion)
	builder.WriteString("| Seq | Stage | Outcome | Reason | Credential minted | Evidence |\n")
	builder.WriteString("| ---: | --- | --- | --- | --- | --- |\n")
	minted := false
	for _, receipt := range receipts {
		minted = minted || receipt.Kind == KindMint || receipt.CredentialMinted
		fmt.Fprintf(&builder, "| %d | %s | %s | %s | %t | `%s` |\n",
			receipt.Sequence, escapeCell(string(receipt.Kind)), escapeCell(receipt.Outcome),
			escapeCell(receipt.ReasonCode), receipt.CredentialMinted, receipt.EvidenceReference)
	}
	if !minted {
		builder.WriteString("\nNo credential was minted for this decision chain.\n")
	} else {
		fmt.Fprintf(&builder, "\nMinted authority: audience `%s`, resource digest `%s`, scope digest `%s`.\n",
			first.Audience, first.ResourceDigest, first.ScopeDigest)
	}
	return builder.String()
}

type SecurityEvent struct {
	SchemaVersion     string         `json:"schema_version"`
	EventID           string         `json:"event_id"`
	Timestamp         time.Time      `json:"timestamp"`
	Kind              Kind           `json:"kind"`
	RunID             string         `json:"run_id"`
	TraceID           string         `json:"trace_id"`
	Tool              string         `json:"tool"`
	Outcome           string         `json:"outcome"`
	ReasonCode        string         `json:"reason_code"`
	EvidenceReference string         `json:"evidence_reference"`
	Attributes        map[string]any `json:"attributes"`
}

func ExportJSONL(writer io.Writer, receipts []Receipt) error {
	buffer := bufio.NewWriter(writer)
	encoder := json.NewEncoder(buffer)
	for _, receipt := range receipts {
		event := SecurityEvent{
			SchemaVersion: "delegated-gateway.security-event/v1", EventID: receipt.ID,
			Timestamp: receipt.OccurredAt, Kind: receipt.Kind, RunID: receipt.RunID,
			TraceID: receipt.TraceID, Tool: receipt.Tool, Outcome: receipt.Outcome,
			ReasonCode: receipt.ReasonCode, EvidenceReference: receipt.EvidenceReference,
			Attributes: Sanitize(map[string]any{
				"subject_id": receipt.SubjectID, "actor_id": receipt.ActorID,
				"host_id": receipt.HostID, "grant_id": receipt.GrantID,
				"capability_id": receipt.CapabilityID, "catalog_version": receipt.CatalogVersion,
				"credential_id": receipt.CredentialID, "resource_digest": receipt.ResourceDigest,
			}),
		}
		if err := encoder.Encode(event); err != nil {
			return fmt.Errorf("encode security event: %w", err)
		}
	}
	return buffer.Flush()
}

func escapeCell(value string) string {
	return strings.ReplaceAll(value, "|", "\\|")
}
