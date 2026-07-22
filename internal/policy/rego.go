package policy

const module = `
package delegated_gateway

import rego.v1

decision := {"outcome": "BLOCK", "reason_code": "DATABASE_DELETE_HARD_DENY"} if {
  input.tool == "delete_database"
} else := {"outcome": "BLOCK", "reason_code": "TENANT_POLICY_DENY"} if {
  input.subject_tenant != input.actor_tenant
} else := {"outcome": "BLOCK", "reason_code": "TENANT_POLICY_DENY"} if {
  not input.resource_tenant_ok
} else := {"outcome": "BLOCK", "reason_code": "REQUIRED_SCOPE_MISSING"} if {
  some scope in input.required_scopes
  not scope in input.requested_scopes
} else := {"outcome": "BLOCK", "reason_code": "EXCESSIVE_SCOPE_REQUEST"} if {
  some scope in input.requested_scopes
  not scope in input.required_scopes
} else := {"outcome": "BLOCK", "reason_code": "SUBJECT_SCOPE_DENIED"} if {
  some scope in input.required_scopes
  not scope in input.permitted_scopes
} else := {"outcome": "REQUIRE_APPROVAL", "reason_code": "APPROVAL_REQUIRED"} if {
  input.risk in {"high", "critical"}
  not input.approval_valid
} else := {"outcome": "ALLOW", "reason_code": "POLICY_ALLOW"}
`
