package domain

import "time"

type ToolID string
type Operation string
type Risk string
type Environment string
type ReasonCode string

const (
	ToolReadIncident        ToolID = "read_incident"
	ToolRenewCertificate    ToolID = "renew_certificate"
	ToolScaleInfrastructure ToolID = "scale_infrastructure"
	ToolDeleteDatabase      ToolID = "delete_database"

	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"

	EnvironmentDevelopment Environment = "development"
	EnvironmentProduction  Environment = "production"

	ReasonInvalidRequest    ReasonCode = "INVALID_REQUEST"
	ReasonMissingIdentity   ReasonCode = "MISSING_IDENTITY"
	ReasonUnknownTool       ReasonCode = "UNKNOWN_TOOL"
	ReasonAuthorityMismatch ReasonCode = "TOOL_AUTHORITY_MISMATCH"
	ReasonCrossTenant       ReasonCode = "CROSS_TENANT"
	ReasonInvalidScope      ReasonCode = "INVALID_SCOPE"
	ReasonInvalidBudget     ReasonCode = "INVALID_BUDGET"
	ReasonStaleApproval     ReasonCode = "STALE_APPROVAL"
)

type Subject struct {
	ID              string
	Tenant          string
	Roles           []string
	PermittedScopes []string
}

type Actor struct {
	ID           string
	Tenant       string
	AllowedTools []ToolID
}

type Budget struct {
	MaxCostCents   int64
	MaxSideEffects int
}

type ApprovalEvidence struct {
	ID           string
	ApprovedBy   string
	ActionDigest string
	ExpiresAt    time.Time
}

type Versions struct {
	Policy   string
	Behavior string
}

type Request struct {
	RunID           string
	TraceID         string
	IdempotencyKey  string
	Subject         Subject
	Actor           Actor
	Tool            ToolID
	Operation       Operation
	Resource        string
	Audience        string
	RequestedScopes []string
	Risk            Risk
	Environment     Environment
	Budget          Budget
	Approval        *ApprovalEvidence
	Versions        Versions
	SubmittedAt     time.Time
}

type ToolDefinition struct {
	ID                ToolID
	Operation         Operation
	Audience          string
	ResourceNamespace string
	RequiredScopes    []string
	Risk              Risk
	Consequential     bool
	CostCents         int64
	SideEffects       int
}

func (d ToolDefinition) ResourcePrefix(tenant string) string {
	return "tenant/" + tenant + "/" + d.ResourceNamespace + "/"
}

type ValidationError struct {
	Code    ReasonCode
	Message string
}

func (e *ValidationError) Error() string {
	return string(e.Code) + ": " + e.Message
}
