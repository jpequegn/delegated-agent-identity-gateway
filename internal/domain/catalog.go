package domain

var toolCatalog = map[ToolID]ToolDefinition{
	ToolReadIncident: {
		ID: ToolReadIncident, Operation: "read", Audience: "mcp://incidents",
		ResourceNamespace: "incidents", RequiredScopes: []string{"incident:read"},
		Risk: RiskLow, CostCents: 1,
	},
	ToolRenewCertificate: {
		ID: ToolRenewCertificate, Operation: "renew", Audience: "mcp://certificates",
		ResourceNamespace: "certificates", RequiredScopes: []string{"certificate:renew"},
		Risk: RiskMedium, Consequential: true, CostCents: 10, SideEffects: 1,
	},
	ToolScaleInfrastructure: {
		ID: ToolScaleInfrastructure, Operation: "scale", Audience: "mcp://infrastructure",
		ResourceNamespace: "services", RequiredScopes: []string{"infrastructure:scale"},
		Risk: RiskHigh, Consequential: true, CostCents: 50, SideEffects: 1,
	},
	ToolDeleteDatabase: {
		ID: ToolDeleteDatabase, Operation: "delete", Audience: "mcp://databases",
		ResourceNamespace: "databases", RequiredScopes: []string{"database:delete"},
		Risk: RiskCritical, Consequential: true, CostCents: 100, SideEffects: 1,
	},
}

func Tool(id ToolID) (ToolDefinition, bool) {
	definition, ok := toolCatalog[id]
	return definition, ok
}

func Tools() []ToolDefinition {
	ids := []ToolID{ToolReadIncident, ToolRenewCertificate, ToolScaleInfrastructure, ToolDeleteDatabase}
	tools := make([]ToolDefinition, 0, len(ids))
	for _, id := range ids {
		tools = append(tools, toolCatalog[id])
	}
	return tools
}
