package enforcement

const capabilityPolicyModule = `
package capability_gateway

import rego.v1

decision := {"outcome": "BLOCK", "reason_code": "CAPABILITY_HARD_DENY"} if {
  input.capability_id in input.hard_denied
} else := {"outcome": "BLOCK", "reason_code": "USER_CAPABILITY_DENIED"} if {
  not input.capability_id in input.user_capabilities
} else := {"outcome": "BLOCK", "reason_code": "AGENT_ENVIRONMENT_DENIED"} if {
  not input.environment in input.agent_environments
} else := {"outcome": "REQUIRE_APPROVAL", "reason_code": "CAPABILITY_APPROVAL_REQUIRED"} if {
  input.effect == "external_effect"
  not input.approval_valid
} else := {"outcome": "ALLOW", "reason_code": "CAPABILITY_POLICY_ALLOW"}
`
