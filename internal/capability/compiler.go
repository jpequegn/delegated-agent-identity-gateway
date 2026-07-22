package capability

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

type Compiler struct {
	clock func() time.Time
}

func NewCompiler(clock func() time.Time) (*Compiler, error) {
	if clock == nil {
		return nil, errors.New("capability compiler clock is required")
	}
	return &Compiler{clock: clock}, nil
}

func (c *Compiler) Compile(version string, sources []Source) (Catalog, error) {
	if version == "" || len(sources) == 0 {
		return Catalog{}, errors.New("catalog version and sources are required")
	}
	var capabilities []Capability
	seen := make(map[string]struct{})
	for _, source := range sources {
		if source.Service == "" || len(source.Document) == 0 {
			return Catalog{}, errors.New("source service and document are required")
		}
		var compiled []Capability
		var err error
		switch source.Kind {
		case SourceOpenAPI:
			compiled, err = compileOpenAPI(source)
		case SourceMCP:
			compiled, err = compileMCP(source)
		default:
			return Catalog{}, fmt.Errorf("unsupported source kind %q", source.Kind)
		}
		if err != nil {
			return Catalog{}, err
		}
		for _, item := range compiled {
			if _, exists := seen[item.ID]; exists {
				return Catalog{}, fmt.Errorf("duplicate capability ID %q", item.ID)
			}
			seen[item.ID] = struct{}{}
			capabilities = append(capabilities, item)
		}
	}
	slices.SortFunc(capabilities, func(left, right Capability) int { return strings.Compare(left.ID, right.ID) })
	return Catalog{SchemaVersion: "delegated-gateway.catalog/v1", Version: version, CreatedAt: c.clock().UTC(), Capabilities: capabilities}, nil
}

type openAPIDocument struct {
	OpenAPI string                          `json:"openapi"`
	Paths   map[string]map[string]operation `json:"paths"`
}

type operation struct {
	OperationID string `json:"operationId"`
}

func compileOpenAPI(source Source) ([]Capability, error) {
	jsonDocument, err := yaml.YAMLToJSON(source.Document)
	if err != nil {
		return nil, fmt.Errorf("decode OpenAPI YAML: %w", err)
	}
	var document openAPIDocument
	if err := json.Unmarshal(jsonDocument, &document); err != nil {
		return nil, fmt.Errorf("decode OpenAPI document: %w", err)
	}
	if !strings.HasPrefix(document.OpenAPI, "3.") || len(document.Paths) == 0 {
		return nil, errors.New("OpenAPI 3.x document with paths is required")
	}
	sourceDigest := digest(source.Document)
	var capabilities []Capability
	for path, pathItem := range document.Paths {
		for method, operation := range pathItem {
			method = strings.ToLower(method)
			if !slices.Contains([]string{"get", "post", "put", "patch", "delete"}, method) {
				continue
			}
			if operation.OperationID == "" {
				return nil, fmt.Errorf("OpenAPI %s %s is missing operationId", strings.ToUpper(method), path)
			}
			mapping, ok := source.Mappings[operation.OperationID]
			if !ok {
				return nil, fmt.Errorf("OpenAPI operation %q has no explicit capability mapping", operation.OperationID)
			}
			capability, err := mappedCapability(source, operation.OperationID, strings.ToUpper(method)+" "+path, sourceDigest, mapping)
			if err != nil {
				return nil, err
			}
			capabilities = append(capabilities, capability)
		}
	}
	return capabilities, nil
}

type mcpManifest struct {
	Tools []struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"inputSchema"`
	} `json:"tools"`
}

func compileMCP(source Source) ([]Capability, error) {
	var manifest mcpManifest
	if err := json.Unmarshal(source.Document, &manifest); err != nil {
		return nil, fmt.Errorf("decode MCP manifest: %w", err)
	}
	if len(manifest.Tools) == 0 {
		return nil, errors.New("MCP manifest contains no tools")
	}
	sourceDigest := digest(source.Document)
	capabilities := make([]Capability, 0, len(manifest.Tools))
	for _, tool := range manifest.Tools {
		mapping, ok := source.Mappings[tool.Name]
		if !ok {
			return nil, fmt.Errorf("MCP tool %q has no explicit capability mapping", tool.Name)
		}
		if mapping.InputConstraints == nil {
			mapping.InputConstraints = tool.InputSchema
		}
		capability, err := mappedCapability(source, tool.Name, "tools/call "+tool.Name, sourceDigest, mapping)
		if err != nil {
			return nil, err
		}
		capabilities = append(capabilities, capability)
	}
	return capabilities, nil
}

func mappedCapability(source Source, operationID, transport, sourceDigest string, mapping Mapping) (Capability, error) {
	if err := ValidateMapping(mapping); err != nil {
		return Capability{}, fmt.Errorf("mapping %q: %w", operationID, err)
	}
	return Capability{
		ID: mapping.CapabilityID, Intent: mapping.Intent, SourceKind: source.Kind,
		SourceService: source.Service, SourceOperation: operationID, TransportMethod: transport,
		ResourcePattern: mapping.ResourcePattern, Risk: mapping.Risk, Effect: mapping.Effect,
		Audience: mapping.Audience, DownstreamResource: mapping.DownstreamResource,
		Scopes: append([]string(nil), mapping.Scopes...), InputConstraints: mapping.InputConstraints,
		SourceDigest: sourceDigest,
	}, nil
}
