package issuer

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type ErrorCode string

const (
	ErrInvalidExchange   ErrorCode = "INVALID_EXCHANGE"
	ErrExpiredAssertion  ErrorCode = "EXPIRED_ASSERTION"
	ErrInvalidDelegation ErrorCode = "INVALID_DELEGATION"
	ErrTargetTooBroad    ErrorCode = "TARGET_TOO_BROAD"
	ErrUnauthorizedScope ErrorCode = "UNAUTHORIZED_SCOPE"
	ErrInvalidCredential ErrorCode = "INVALID_CREDENTIAL"
	ErrAuthorityMismatch ErrorCode = "AUTHORITY_MISMATCH"
	ErrCredentialReplay  ErrorCode = "CREDENTIAL_REPLAY"
)

type ExchangeError struct {
	Code    ErrorCode
	Message string
}

func (e *ExchangeError) Error() string {
	return string(e.Code) + ": " + e.Message
}

type Clock func() time.Time

type Assertion struct {
	ID                 string
	Tenant             string
	ExpiresAt          time.Time
	Scopes             []string
	AuthorizedSubjects []string
}

type ExchangeRequest struct {
	SubjectToken   Assertion
	ActorToken     Assertion
	Audience       string
	Resource       string
	Operation      string
	GrantedScopes  []string
	TTL            time.Duration
	DelegationHint []string
}

type Credential struct {
	ID               string    `json:"id"`
	Audience         string    `json:"audience"`
	ExpiresAt        time.Time `json:"expires_at"`
	ScopeDigest      string    `json:"scope_digest"`
	ResourceDigest   string    `json:"resource_digest"`
	DelegationDigest string    `json:"delegation_digest"`
	raw              string
}

func (c Credential) BoundaryToken() string {
	return c.raw
}

func (c Credential) String() string {
	return fmt.Sprintf("Credential{id=%s audience=%s expires_at=%s}", c.ID, c.Audience, c.ExpiresAt.UTC().Format(time.RFC3339))
}

func (c Credential) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprintf(state, "Credential{id=%s audience=%s expires_at=%s}", c.ID, c.Audience, c.ExpiresAt.UTC().Format(time.RFC3339))
}

type Issuer interface {
	Exchange(context.Context, ExchangeRequest) (Credential, error)
}

type LocalIssuer struct {
	key    ed25519.PrivateKey
	keyID  string
	clock  Clock
	maxTTL time.Duration
	calls  atomic.Int64
	serial atomic.Uint64
}

func NewLocalIssuer(key ed25519.PrivateKey, keyID string, clock Clock) (*LocalIssuer, error) {
	if len(key) != ed25519.PrivateKeySize || keyID == "" || clock == nil {
		return nil, exchangeError(ErrInvalidExchange, "issuer key, key identifier, and clock are required")
	}
	return &LocalIssuer{key: key, keyID: keyID, clock: clock, maxTTL: 5 * time.Minute}, nil
}

func (i *LocalIssuer) Calls() int64 {
	return i.calls.Load()
}

func (i *LocalIssuer) Exchange(_ context.Context, request ExchangeRequest) (Credential, error) {
	i.calls.Add(1)
	now := i.clock().UTC()
	if request.SubjectToken.ID == "" || request.ActorToken.ID == "" || request.SubjectToken.Tenant == "" {
		return Credential{}, exchangeError(ErrInvalidExchange, "subject and actor assertions are required")
	}
	if !request.SubjectToken.ExpiresAt.After(now) || !request.ActorToken.ExpiresAt.After(now) {
		return Credential{}, exchangeError(ErrExpiredAssertion, "input assertion has expired")
	}
	if request.SubjectToken.Tenant != request.ActorToken.Tenant || !slices.Contains(request.ActorToken.AuthorizedSubjects, request.SubjectToken.ID) {
		return Credential{}, exchangeError(ErrInvalidDelegation, "actor is not delegated by the subject tenant and identity")
	}
	if !narrowTarget(request.Audience, request.Resource, request.SubjectToken.Tenant) {
		return Credential{}, exchangeError(ErrTargetTooBroad, "audience and resource must identify one tenant target")
	}
	if request.Operation == "" || len(request.GrantedScopes) == 0 || request.TTL <= 0 || request.TTL > i.maxTTL {
		return Credential{}, exchangeError(ErrInvalidExchange, "operation, scopes, and a short positive TTL are required")
	}
	for _, scope := range request.GrantedScopes {
		if !slices.Contains(request.SubjectToken.Scopes, scope) {
			return Credential{}, exchangeError(ErrUnauthorizedScope, "granted scope exceeds the subject assertion")
		}
	}
	delegation := []string{request.SubjectToken.ID, request.ActorToken.ID}
	if len(request.DelegationHint) > 0 && !slices.Equal(request.DelegationHint, delegation) {
		return Credential{}, exchangeError(ErrInvalidDelegation, "delegation hint does not match subject and actor")
	}
	id := fmt.Sprintf("cred-%d", i.serial.Add(1))
	expiresAt := now.Add(request.TTL)
	claims := authorityClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "delegated-agent-identity-gateway", Subject: request.SubjectToken.ID,
			Audience: jwt.ClaimStrings{request.Audience}, ExpiresAt: jwt.NewNumericDate(expiresAt),
			NotBefore: jwt.NewNumericDate(now), IssuedAt: jwt.NewNumericDate(now), ID: id,
		},
		Actor: request.ActorToken.ID, Tenant: request.SubjectToken.Tenant,
		Resource: request.Resource, Operation: request.Operation,
		Scopes: append([]string(nil), request.GrantedScopes...), DelegationDigest: digest(strings.Join(delegation, "|")),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = i.keyID
	raw, err := token.SignedString(i.key)
	if err != nil {
		return Credential{}, exchangeError(ErrInvalidExchange, "credential signing failed")
	}
	return Credential{
		ID: id, Audience: request.Audience, ExpiresAt: expiresAt,
		ScopeDigest: digest(strings.Join(request.GrantedScopes, "|")), ResourceDigest: digest(request.Resource),
		DelegationDigest: claims.DelegationDigest, raw: raw,
	}, nil
}

type MockIssuer struct {
	Credential Credential
	Err        error
	calls      atomic.Int64
}

func (i *MockIssuer) Exchange(_ context.Context, _ ExchangeRequest) (Credential, error) {
	i.calls.Add(1)
	return i.Credential, i.Err
}

func (i *MockIssuer) Calls() int64 {
	return i.calls.Load()
}

type authorityClaims struct {
	jwt.RegisteredClaims
	Actor            string   `json:"act"`
	Tenant           string   `json:"tenant"`
	Resource         string   `json:"resource"`
	Operation        string   `json:"operation"`
	Scopes           []string `json:"scope"`
	DelegationDigest string   `json:"delegation_digest"`
}

type UseConstraints struct {
	Audience       string
	Resource       string
	Operation      string
	Tenant         string
	Subject        string
	Actor          string
	RequiredScopes []string
}

type VerifiedAuthority struct {
	CredentialID     string
	Subject          string
	Actor            string
	Tenant           string
	Audience         string
	Resource         string
	Operation        string
	Scopes           []string
	DelegationDigest string
	ExpiresAt        time.Time
}

type LocalValidator struct {
	key    ed25519.PublicKey
	clock  Clock
	used   map[string]struct{}
	usedMu sync.Mutex
}

func NewLocalValidator(key ed25519.PublicKey, clock Clock) (*LocalValidator, error) {
	if len(key) != ed25519.PublicKeySize || clock == nil {
		return nil, exchangeError(ErrInvalidCredential, "validator key and clock are required")
	}
	return &LocalValidator{key: key, clock: clock, used: make(map[string]struct{})}, nil
}

func (v *LocalValidator) Validate(raw string, constraints UseConstraints) (VerifiedAuthority, error) {
	claims := &authorityClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodEdDSA {
			return nil, errors.New("unexpected signing method")
		}
		return v.key, nil
	}, jwt.WithIssuer("delegated-agent-identity-gateway"), jwt.WithTimeFunc(v.clock), jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}))
	if err != nil || !token.Valid {
		return VerifiedAuthority{}, exchangeError(ErrInvalidCredential, "credential signature or registered claims are invalid")
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != constraints.Audience || claims.Resource != constraints.Resource ||
		claims.Operation != constraints.Operation || claims.Tenant != constraints.Tenant || claims.Subject != constraints.Subject || claims.Actor != constraints.Actor {
		return VerifiedAuthority{}, exchangeError(ErrAuthorityMismatch, "credential is not bound to this tool invocation")
	}
	for _, scope := range constraints.RequiredScopes {
		if !slices.Contains(claims.Scopes, scope) {
			return VerifiedAuthority{}, exchangeError(ErrAuthorityMismatch, "credential scope does not satisfy the tool invocation")
		}
	}
	v.usedMu.Lock()
	defer v.usedMu.Unlock()
	if _, seen := v.used[claims.ID]; seen {
		return VerifiedAuthority{}, exchangeError(ErrCredentialReplay, "credential has already been consumed")
	}
	v.used[claims.ID] = struct{}{}
	return VerifiedAuthority{
		CredentialID: claims.ID, Subject: claims.Subject, Actor: claims.Actor, Tenant: claims.Tenant,
		Audience: claims.Audience[0], Resource: claims.Resource, Operation: claims.Operation,
		Scopes: append([]string(nil), claims.Scopes...), DelegationDigest: claims.DelegationDigest,
		ExpiresAt: claims.ExpiresAt.Time,
	}, nil
}

func narrowTarget(audience, resource, tenant string) bool {
	return strings.HasPrefix(audience, "mcp://") && !strings.ContainsAny(audience, "* ") &&
		strings.HasPrefix(resource, "tenant/"+tenant+"/") && !strings.Contains(resource, "*") &&
		!strings.HasSuffix(resource, "/")
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func exchangeError(code ErrorCode, message string) error {
	return &ExchangeError{Code: code, Message: message}
}
