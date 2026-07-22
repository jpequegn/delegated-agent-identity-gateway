package capability

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type SourceKind string
type Effect string
type ChangeKind string

const (
	SourceOpenAPI SourceKind = "openapi"
	SourceMCP     SourceKind = "mcp"

	EffectRead     Effect = "read"
	EffectWrite    Effect = "write"
	EffectExternal Effect = "external_effect"

	ChangeCompatible ChangeKind = "compatible"
	ChangeNarrowing  ChangeKind = "narrowing"
	ChangeBroadening ChangeKind = "broadening"
	ChangeBreaking   ChangeKind = "breaking"
)

type Mapping struct {
	CapabilityID       string         `json:"capability_id"`
	Intent             string         `json:"intent"`
	ResourcePattern    string         `json:"resource_pattern"`
	Risk               string         `json:"risk"`
	Effect             Effect         `json:"effect"`
	Audience           string         `json:"audience"`
	DownstreamResource string         `json:"downstream_resource"`
	Scopes             []string       `json:"scopes"`
	InputConstraints   map[string]any `json:"input_constraints,omitempty"`
}

type Source struct {
	Kind     SourceKind
	Service  string
	Document []byte
	Mappings map[string]Mapping
}

type Capability struct {
	ID                 string         `json:"id"`
	Intent             string         `json:"intent"`
	SourceKind         SourceKind     `json:"source_kind"`
	SourceService      string         `json:"source_service"`
	SourceOperation    string         `json:"source_operation"`
	TransportMethod    string         `json:"transport_method,omitempty"`
	ResourcePattern    string         `json:"resource_pattern"`
	Risk               string         `json:"risk"`
	Effect             Effect         `json:"effect"`
	Audience           string         `json:"audience"`
	DownstreamResource string         `json:"downstream_resource"`
	Scopes             []string       `json:"scopes"`
	InputConstraints   map[string]any `json:"input_constraints,omitempty"`
	SourceDigest       string         `json:"source_digest"`
}

type Catalog struct {
	SchemaVersion string       `json:"schema_version"`
	Version       string       `json:"version"`
	CreatedAt     time.Time    `json:"created_at"`
	Capabilities  []Capability `json:"capabilities"`
	KeyID         string       `json:"key_id,omitempty"`
	Signature     string       `json:"signature,omitempty"`
}

func (c Catalog) Capability(id string) (Capability, bool) {
	for _, item := range c.Capabilities {
		if item.ID == id {
			return item, true
		}
	}
	return Capability{}, false
}

func (c Catalog) Digest() (string, error) {
	payload, err := canonicalCatalog(c)
	if err != nil {
		return "", err
	}
	return digest(payload), nil
}

type Signer struct {
	privateKey ed25519.PrivateKey
	keyID      string
}

func NewSigner(privateKey ed25519.PrivateKey, keyID string) (*Signer, error) {
	if len(privateKey) != ed25519.PrivateKeySize || keyID == "" {
		return nil, errors.New("catalog signer requires an Ed25519 key and key identifier")
	}
	return &Signer{privateKey: privateKey, keyID: keyID}, nil
}

func (s *Signer) Sign(catalog Catalog) (Catalog, error) {
	catalog.KeyID = s.keyID
	catalog.Signature = ""
	payload, err := canonicalCatalog(catalog)
	if err != nil {
		return Catalog{}, err
	}
	catalog.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.privateKey, payload))
	return catalog, nil
}

func Verify(catalog Catalog, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize || catalog.Signature == "" || catalog.KeyID == "" {
		return errors.New("catalog signature metadata is incomplete")
	}
	signature, err := base64.RawURLEncoding.DecodeString(catalog.Signature)
	if err != nil {
		return errors.New("catalog signature is malformed")
	}
	catalog.Signature = ""
	payload, err := canonicalCatalog(catalog)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return errors.New("catalog signature verification failed")
	}
	return nil
}

func ValidateMapping(mapping Mapping) error {
	if mapping.CapabilityID == "" || mapping.Intent == "" || mapping.ResourcePattern == "" || mapping.Risk == "" ||
		mapping.Audience == "" || mapping.DownstreamResource == "" || len(mapping.Scopes) == 0 {
		return errors.New("mapping must explicitly define intent and downstream authority")
	}
	if mapping.Effect != EffectRead && mapping.Effect != EffectWrite && mapping.Effect != EffectExternal {
		return fmt.Errorf("unsupported effect %q", mapping.Effect)
	}
	if strings.Contains(mapping.CapabilityID, " ") || strings.Contains(mapping.Audience, "*") {
		return errors.New("capability ID and audience must be narrow identifiers")
	}
	return nil
}

func canonicalCatalog(catalog Catalog) ([]byte, error) {
	catalog.Signature = ""
	slices.SortFunc(catalog.Capabilities, func(left, right Capability) int { return strings.Compare(left.ID, right.ID) })
	return json.Marshal(catalog)
}

func digest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
