package domain

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

var scopePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*:[a-z*][a-z0-9_*-]*$`)

func ValidateRequest(request Request, now time.Time) error {
	if request.RunID == "" || request.TraceID == "" || request.IdempotencyKey == "" {
		return validationError(ReasonInvalidRequest, "run, trace, and idempotency identifiers are required")
	}
	if request.Subject.ID == "" || request.Subject.Tenant == "" || request.Actor.ID == "" || request.Actor.Tenant == "" {
		return validationError(ReasonMissingIdentity, "subject and actor identity are required")
	}
	definition, ok := Tool(request.Tool)
	if !ok {
		return validationError(ReasonUnknownTool, "tool is not registered")
	}
	if request.Operation != definition.Operation || request.Audience != definition.Audience {
		return validationError(ReasonAuthorityMismatch, "operation or audience does not match tool manifest")
	}
	if request.Subject.Tenant != request.Actor.Tenant || !strings.HasPrefix(request.Resource, definition.ResourcePrefix(request.Subject.Tenant)) {
		return validationError(ReasonCrossTenant, "identity and resource tenants must match")
	}
	if !slices.Contains(request.Actor.AllowedTools, request.Tool) {
		return validationError(ReasonAuthorityMismatch, "actor is not registered for the tool")
	}
	if len(request.RequestedScopes) == 0 {
		return validationError(ReasonInvalidScope, "at least one scope is required")
	}
	for _, scope := range request.RequestedScopes {
		if !scopePattern.MatchString(scope) {
			return validationError(ReasonInvalidScope, "scope has invalid syntax")
		}
	}
	if request.Budget.MaxCostCents < 0 || request.Budget.MaxSideEffects < 0 {
		return validationError(ReasonInvalidBudget, "budgets cannot be negative")
	}
	if request.Approval != nil && !request.Approval.ExpiresAt.After(now) {
		return validationError(ReasonStaleApproval, "approval evidence has expired")
	}
	if request.Versions.Policy == "" || request.Versions.Behavior == "" || request.SubmittedAt.IsZero() {
		return validationError(ReasonInvalidRequest, "version and submission metadata are required")
	}
	return nil
}

func validationError(code ReasonCode, message string) error {
	return &ValidationError{Code: code, Message: message}
}
