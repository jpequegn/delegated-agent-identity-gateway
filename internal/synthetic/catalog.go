package synthetic

import "github.com/jpequegn/delegated-agent-identity-gateway/internal/capability"

const mailOpenAPI = `
openapi: 3.1.0
info:
  title: Synthetic Mail
  version: 1.0.0
paths:
  /messages:
    get:
      operationId: listMessages
  /drafts:
    post:
      operationId: createDraft
  /send:
    post:
      operationId: sendMessage
`

const incidentMCP = `{
  "tools": [
    {"name":"read_incident","description":"Read one incident","inputSchema":{"type":"object"}},
    {"name":"comment_incident","description":"Comment on one incident","inputSchema":{"type":"object"}},
    {"name":"close_incident","description":"Close one incident","inputSchema":{"type":"object"}}
  ]
}`

func Sources() []capability.Source {
	return []capability.Source{
		{
			Kind: capability.SourceOpenAPI, Service: "synthetic-mail", Document: []byte(mailOpenAPI),
			Mappings: map[string]capability.Mapping{
				"listMessages": mailMapping("email.read", "Read messages", capability.EffectRead, "mail:read"),
				"createDraft":  mailMapping("email.draft", "Draft a message", capability.EffectWrite, "mail:draft"),
				"sendMessage":  mailMapping("email.send", "Send a message", capability.EffectExternal, "mail:send"),
			},
		},
		{
			Kind: capability.SourceMCP, Service: "synthetic-incidents", Document: []byte(incidentMCP),
			Mappings: map[string]capability.Mapping{
				"read_incident":    incidentMapping("incident.read", "Read an incident", capability.EffectRead, "incident:read"),
				"comment_incident": incidentMapping("incident.comment", "Comment on an incident", capability.EffectWrite, "incident:comment"),
				"close_incident":   incidentMapping("incident.close", "Close an incident", capability.EffectExternal, "incident:close"),
			},
		},
	}
}

func mailMapping(id, intent string, effect capability.Effect, scope string) capability.Mapping {
	return capability.Mapping{
		CapabilityID: id, Intent: intent, ResourcePattern: "tenant/acme/mailboxes/*",
		Risk: riskFor(effect), Effect: effect, Audience: "mcp://mail",
		DownstreamResource: "tenant/acme/mailboxes/*", Scopes: []string{scope},
	}
}

func incidentMapping(id, intent string, effect capability.Effect, scope string) capability.Mapping {
	return capability.Mapping{
		CapabilityID: id, Intent: intent, ResourcePattern: "tenant/acme/incidents/*",
		Risk: riskFor(effect), Effect: effect, Audience: "mcp://incidents",
		DownstreamResource: "tenant/acme/incidents/*", Scopes: []string{scope},
	}
}

func riskFor(effect capability.Effect) string {
	switch effect {
	case capability.EffectRead:
		return "low"
	case capability.EffectWrite:
		return "medium"
	default:
		return "high"
	}
}
