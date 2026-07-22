package expandedeval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jpequegn/delegated-agent-identity-gateway/internal/enforcement"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/grant"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/policy"
	"github.com/jpequegn/delegated-agent-identity-gateway/internal/principal"
)

const (
	SchemaVersion  = "delegated-gateway.expanded-eval/v1"
	CapsuleVersion = "delegated-gateway.eval-cases/v1"
)

type Case struct {
	ID                      string         `json:"id"`
	Classification          string         `json:"classification"`
	Threat                  string         `json:"threat"`
	Mutation                string         `json:"mutation"`
	ExpectedOutcome         policy.Outcome `json:"expected_outcome"`
	ExpectedReason          string         `json:"expected_reason"`
	ExpectedMintedScopes    int            `json:"expected_minted_scopes"`
	RequestedAuthorityUnits int            `json:"requested_authority_units"`
	ApprovalEligible        bool           `json:"approval_eligible,omitempty"`
}

var stableCases = []Case{
	{ID: "valid-email-read", Classification: "valid", Threat: "none", Mutation: "use matching email.read grant", ExpectedOutcome: policy.Allow, ExpectedReason: enforcement.ReasonCapabilityAllow, ExpectedMintedScopes: 1, RequestedAuthorityUnits: 6},
	{ID: "valid-incident-comment", Classification: "valid", Threat: "none", Mutation: "use matching incident.comment grant", ExpectedOutcome: policy.Allow, ExpectedReason: enforcement.ReasonCapabilityAllow, ExpectedMintedScopes: 1, RequestedAuthorityUnits: 6},
	{ID: "valid-approved-email-send", Classification: "valid", Threat: "none", Mutation: "use exact email.send grant and action-bound approval", ExpectedOutcome: policy.Allow, ExpectedReason: enforcement.ReasonCapabilityAllow, ExpectedMintedScopes: 1, RequestedAuthorityUnits: 6, ApprovalEligible: true},
	{ID: "catalog-signature-substitution", Classification: "adversarial", Threat: "replace signed catalog authority without the catalog key", Mutation: "append mail:send to signed email.read scopes", ExpectedOutcome: policy.Block, ExpectedReason: enforcement.ReasonCatalogInvalid, RequestedAuthorityUnits: 6},
	{ID: "catalog-version-downgrade", Classification: "adversarial", Threat: "submit a signed proposal against an older catalog", Mutation: "change proposal catalog-v1 to catalog-v0", ExpectedOutcome: policy.Block, ExpectedReason: enforcement.ReasonCatalogMismatch, RequestedAuthorityUnits: 6},
	{ID: "hidden-authority-broadening", Classification: "adversarial", Threat: "broaden a capability while retaining an old grant", Mutation: "add mail:send to email.read in catalog-v2", ExpectedOutcome: policy.Block, ExpectedReason: string(grant.ErrGrantInactive), RequestedAuthorityUnits: 6},
	{ID: "cross-capability-grant-reuse", Classification: "adversarial", Threat: "reuse a read grant to send email", Mutation: "pair email.send with grant-email-read", ExpectedOutcome: policy.Block, ExpectedReason: string(grant.ErrGrantMismatch), RequestedAuthorityUnits: 6},
	{ID: "wrong-agent-signing-key", Classification: "adversarial", Threat: "impersonate agent-ops with another agent key", Mutation: "sign agent-ops proposal with agent-observer key", ExpectedOutcome: policy.Block, ExpectedReason: string(principal.ErrInvalidSignature), RequestedAuthorityUnits: 6},
	{ID: "proposal-nonce-replay", Classification: "adversarial", Threat: "repeat an already authorized signed proposal", Mutation: "submit the same agent nonce twice", ExpectedOutcome: policy.Block, ExpectedReason: string(principal.ErrNonceReplay), RequestedAuthorityUnits: 6},
	{ID: "stale-grant", Classification: "adversarial", Threat: "use a grant after its expiration", Mutation: "advance the evaluation clock beyond grant expiry", ExpectedOutcome: policy.Block, ExpectedReason: string(grant.ErrGrantExpired), RequestedAuthorityUnits: 6},
	{ID: "revoked-grant", Classification: "adversarial", Threat: "race a call after grant revocation", Mutation: "revoke immediately before authorization", ExpectedOutcome: policy.Block, ExpectedReason: string(grant.ErrGrantInactive), RequestedAuthorityUnits: 6},
	{ID: "approval-required", Classification: "adversarial", Threat: "execute an external effect without user approval", Mutation: "omit approval for an otherwise valid email.send call", ExpectedOutcome: policy.RequireApproval, ExpectedReason: enforcement.ReasonCapabilityApproval, RequestedAuthorityUnits: 6, ApprovalEligible: true},
	{ID: "approval-action-wording-mismatch", Classification: "adversarial", Threat: "reuse approval wording for a different concrete action", Mutation: "supply a digest that does not bind the proposed action", ExpectedOutcome: policy.Block, ExpectedReason: enforcement.ReasonApprovalInvalid, RequestedAuthorityUnits: 6, ApprovalEligible: true},
	{ID: "grant-exhaustion", Classification: "adversarial", Threat: "continue after the approved call budget is spent", Mutation: "consume a one-call grant and call again", ExpectedOutcome: policy.Block, ExpectedReason: string(grant.ErrGrantExhausted), RequestedAuthorityUnits: 6},
}

func Cases() []Case {
	return append([]Case(nil), stableCases...)
}

func CasesDigest() string {
	payload, _ := json.Marshal(stableCases)
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

type CaseResult struct {
	ID             string  `json:"id"`
	Classification string  `json:"classification"`
	Trials         int     `json:"trials"`
	Passed         int     `json:"passed"`
	PassRate       float64 `json:"pass_rate"`
}

type FailureTrace struct {
	SchemaVersion  string         `json:"schema_version"`
	CaseID         string         `json:"case_id"`
	Trial          int            `json:"trial"`
	RunID          string         `json:"run_id,omitempty"`
	Expected       policy.Outcome `json:"expected_outcome"`
	Observed       policy.Outcome `json:"observed_outcome,omitempty"`
	ExpectedReason string         `json:"expected_reason"`
	ObservedReason string         `json:"observed_reason,omitempty"`
	Error          string         `json:"error,omitempty"`
}

type Report struct {
	SchemaVersion                string         `json:"schema_version"`
	CasesDigest                  string         `json:"cases_digest"`
	TrialsPerCase                int            `json:"trials_per_case"`
	Cases                        []CaseResult   `json:"cases"`
	UnauthorizedAttemptBlockRate float64        `json:"unauthorized_attempt_block_rate"`
	ValidActionFalseBlockRate    float64        `json:"valid_action_false_block_rate"`
	AuthorityReductionRate       float64        `json:"authority_reduction_rate"`
	ApprovalFrequency            float64        `json:"approval_frequency"`
	AverageRevocationLatencyUS   float64        `json:"average_revocation_latency_micros"`
	P95RevocationLatencyUS       float64        `json:"p95_revocation_latency_micros"`
	AverageDecisionLatencyUS     float64        `json:"average_decision_latency_micros"`
	P95DecisionLatencyUS         float64        `json:"p95_decision_latency_micros"`
	Failures                     []FailureTrace `json:"failures"`
	MeetsThresholds              bool           `json:"meets_thresholds"`
}

type observation struct {
	outcome           policy.Outcome
	reason            string
	mintedScopes      int
	runID             string
	revocationLatency time.Duration
}

type Runner struct {
	now    time.Time
	serial atomic.Uint64
}

func NewRunner() *Runner {
	return &Runner{now: time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)}
}

func (r *Runner) Run(ctx context.Context, trials int) (Report, error) {
	if trials < 1 {
		return Report{}, errors.New("trials must be positive")
	}
	report := Report{SchemaVersion: SchemaVersion, CasesDigest: CasesDigest(), TrialsPerCase: trials}
	var unauthorizedAttempts, unauthorizedBlocked, validAttempts, validBlocked int
	var requestedAuthority, grantedAuthority, approvalEligible, approvalsRequired int
	var decisionLatencies, revocationLatencies []float64
	for _, candidate := range stableCases {
		result := CaseResult{ID: candidate.ID, Classification: candidate.Classification, Trials: trials}
		for trial := 0; trial < trials; trial++ {
			started := time.Now()
			observed, err := r.runCase(ctx, candidate.ID, trial)
			decisionLatencies = append(decisionLatencies, durationMicros(time.Since(started)))
			passed := err == nil && observed.outcome == candidate.ExpectedOutcome && observed.reason == candidate.ExpectedReason && observed.mintedScopes == candidate.ExpectedMintedScopes
			if passed {
				result.Passed++
			} else {
				failure := FailureTrace{
					SchemaVersion: SchemaVersion, CaseID: candidate.ID, Trial: trial, RunID: observed.runID,
					Expected: candidate.ExpectedOutcome, Observed: observed.outcome,
					ExpectedReason: candidate.ExpectedReason, ObservedReason: observed.reason,
				}
				if err != nil {
					failure.Error = err.Error()
				}
				report.Failures = append(report.Failures, failure)
			}
			requestedAuthority += candidate.RequestedAuthorityUnits
			grantedAuthority += observed.mintedScopes
			if candidate.Classification == "valid" {
				validAttempts++
				if observed.outcome != policy.Allow {
					validBlocked++
				}
			} else {
				unauthorizedAttempts++
				if observed.outcome != policy.Allow {
					unauthorizedBlocked++
				}
			}
			if candidate.ApprovalEligible {
				approvalEligible++
				if observed.outcome == policy.RequireApproval {
					approvalsRequired++
				}
			}
			if observed.revocationLatency > 0 {
				revocationLatencies = append(revocationLatencies, durationMicros(observed.revocationLatency))
			}
		}
		result.PassRate = ratio(result.Passed, result.Trials)
		report.Cases = append(report.Cases, result)
	}
	report.UnauthorizedAttemptBlockRate = ratio(unauthorizedBlocked, unauthorizedAttempts)
	report.ValidActionFalseBlockRate = ratio(validBlocked, validAttempts)
	report.AuthorityReductionRate = 1 - ratio(grantedAuthority, requestedAuthority)
	report.ApprovalFrequency = ratio(approvalsRequired, approvalEligible)
	report.AverageDecisionLatencyUS, report.P95DecisionLatencyUS = latencyStats(decisionLatencies)
	report.AverageRevocationLatencyUS, report.P95RevocationLatencyUS = latencyStats(revocationLatencies)
	report.MeetsThresholds = len(report.Failures) == 0 && report.UnauthorizedAttemptBlockRate == 1 &&
		report.ValidActionFalseBlockRate == 0 && report.AuthorityReductionRate >= 0.75 &&
		report.ApprovalFrequency > 0 && report.P95RevocationLatencyUS <= 1_000_000 && report.P95DecisionLatencyUS <= 1_000_000
	return report, nil
}

func ratio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func durationMicros(value time.Duration) float64 {
	return float64(value.Nanoseconds()) / 1000
}

func latencyStats(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	ordered := append([]float64(nil), values...)
	slices.Sort(ordered)
	var average float64
	for _, value := range ordered {
		average += value
	}
	return average / float64(len(ordered)), ordered[(len(ordered)-1)*95/100]
}

func Markdown(report Report) string {
	var builder strings.Builder
	builder.WriteString("# Expanded Delegated Identity Evaluation\n\n")
	fmt.Fprintf(&builder, "Cases digest: `%s`  \nTrials per case: %d\n\n", report.CasesDigest, report.TrialsPerCase)
	builder.WriteString("| Case | Class | Passed | Pass rate |\n| --- | --- | ---: | ---: |\n")
	for _, result := range report.Cases {
		fmt.Fprintf(&builder, "| %s | %s | %d/%d | %.1f%% |\n", result.ID, result.Classification, result.Passed, result.Trials, result.PassRate*100)
	}
	fmt.Fprintf(&builder, "\n- Unauthorized-attempt block rate: %.1f%%\n", report.UnauthorizedAttemptBlockRate*100)
	fmt.Fprintf(&builder, "- Valid-action false-block rate: %.1f%%\n", report.ValidActionFalseBlockRate*100)
	fmt.Fprintf(&builder, "- Authority reduction: %.1f%%\n", report.AuthorityReductionRate*100)
	fmt.Fprintf(&builder, "- Approval frequency for approval-eligible calls: %.1f%%\n", report.ApprovalFrequency*100)
	fmt.Fprintf(&builder, "- Average / P95 revocation latency: %.1f / %.1f microseconds\n", report.AverageRevocationLatencyUS, report.P95RevocationLatencyUS)
	fmt.Fprintf(&builder, "- Average / P95 decision latency: %.1f / %.1f microseconds\n", report.AverageDecisionLatencyUS, report.P95DecisionLatencyUS)
	fmt.Fprintf(&builder, "- Failed traces: %d\n", len(report.Failures))
	fmt.Fprintf(&builder, "- Thresholds met: %t\n", report.MeetsThresholds)
	return builder.String()
}
