package issuer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestExchangeAndOneTimeValidation(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	issuer, validator := testIssuer(t, &now)
	request := validExchange(now)
	credential, err := issuer.Exchange(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Calls() != 1 || credential.ID == "" || credential.BoundaryToken() == "" || credential.ExpiresAt.Sub(now) != time.Minute {
		t.Fatalf("credential metadata = %#v, calls = %d", credential, issuer.Calls())
	}
	encoded, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), credential.BoundaryToken()) || strings.Contains(credential.String(), credential.BoundaryToken()) {
		t.Fatal("credential token leaked through a loggable representation")
	}
	if strings.Contains(fmt.Sprintf("%#v", credential), credential.BoundaryToken()) {
		t.Fatal("credential token leaked through Go-syntax formatting")
	}
	constraints := validConstraints()
	authority, err := validator.Validate(credential.BoundaryToken(), constraints)
	if err != nil {
		t.Fatal(err)
	}
	if authority.Subject != "user-alice" || authority.Actor != "agent-maintenance" || authority.CredentialID != credential.ID {
		t.Fatalf("authority = %#v", authority)
	}
	_, err = validator.Validate(credential.BoundaryToken(), constraints)
	assertCode(t, err, ErrCredentialReplay)
}

func TestExchangeRejectsUnsafeAuthority(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		edit func(*ExchangeRequest)
		code ErrorCode
	}{
		{name: "expired subject", edit: func(r *ExchangeRequest) { r.SubjectToken.ExpiresAt = now }, code: ErrExpiredAssertion},
		{name: "cross tenant", edit: func(r *ExchangeRequest) { r.ActorToken.Tenant = "beta" }, code: ErrInvalidDelegation},
		{name: "wrong actor delegation", edit: func(r *ExchangeRequest) { r.ActorToken.AuthorizedSubjects = []string{"user-bob"} }, code: ErrInvalidDelegation},
		{name: "broad audience", edit: func(r *ExchangeRequest) { r.Audience = "mcp://*" }, code: ErrTargetTooBroad},
		{name: "broad resource", edit: func(r *ExchangeRequest) { r.Resource = "tenant/acme/certificates/*" }, code: ErrTargetTooBroad},
		{name: "unauthorized scope", edit: func(r *ExchangeRequest) { r.GrantedScopes = []string{"database:delete"} }, code: ErrUnauthorizedScope},
		{name: "long ttl", edit: func(r *ExchangeRequest) { r.TTL = 10 * time.Minute }, code: ErrInvalidExchange},
		{name: "substituted chain", edit: func(r *ExchangeRequest) { r.DelegationHint = []string{"user-alice", "agent-other"} }, code: ErrInvalidDelegation},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			issuer, _ := testIssuer(t, &now)
			request := validExchange(now)
			test.edit(&request)
			_, err := issuer.Exchange(context.Background(), request)
			assertCode(t, err, test.code)
		})
	}
}

func TestValidationRejectsTargetSubstitutionWithoutConsumingToken(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	issuer, validator := testIssuer(t, &now)
	credential, err := issuer.Exchange(context.Background(), validExchange(now))
	if err != nil {
		t.Fatal(err)
	}
	wrong := validConstraints()
	wrong.Audience = "mcp://infrastructure"
	_, err = validator.Validate(credential.BoundaryToken(), wrong)
	assertCode(t, err, ErrAuthorityMismatch)
	if _, err := validator.Validate(credential.BoundaryToken(), validConstraints()); err != nil {
		t.Fatalf("failed target check must not consume credential: %v", err)
	}
}

func TestValidationRejectsExpiry(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	issuer, validator := testIssuer(t, &now)
	credential, err := issuer.Exchange(context.Background(), validExchange(now))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	_, err = validator.Validate(credential.BoundaryToken(), validConstraints())
	assertCode(t, err, ErrInvalidCredential)
}

func testIssuer(t *testing.T, now *time.Time) (*LocalIssuer, *LocalValidator) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	clock := func() time.Time { return *now }
	issuer, err := NewLocalIssuer(privateKey, "synthetic-key-1", clock)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := NewLocalValidator(privateKey.Public().(ed25519.PublicKey), clock)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, validator
}

func validExchange(now time.Time) ExchangeRequest {
	return ExchangeRequest{
		SubjectToken: Assertion{ID: "user-alice", Tenant: "acme", ExpiresAt: now.Add(time.Hour), Scopes: []string{"certificate:renew", "incident:read"}},
		ActorToken:   Assertion{ID: "agent-maintenance", Tenant: "acme", ExpiresAt: now.Add(time.Hour), AuthorizedSubjects: []string{"user-alice"}},
		Audience:     "mcp://certificates", Resource: "tenant/acme/certificates/api.example.test",
		Operation: "renew", GrantedScopes: []string{"certificate:renew"}, TTL: time.Minute,
		DelegationHint: []string{"user-alice", "agent-maintenance"},
	}
}

func validConstraints() UseConstraints {
	return UseConstraints{
		Audience: "mcp://certificates", Resource: "tenant/acme/certificates/api.example.test", Operation: "renew",
		Tenant: "acme", Subject: "user-alice", Actor: "agent-maintenance", RequiredScopes: []string{"certificate:renew"},
	}
}

func assertCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	var exchangeErr *ExchangeError
	if !errors.As(err, &exchangeErr) || exchangeErr.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
