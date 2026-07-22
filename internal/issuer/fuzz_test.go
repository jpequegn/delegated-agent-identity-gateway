package issuer

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func FuzzTokenValidation(f *testing.F) {
	f.Add("")
	f.Add("not-a-token")
	f.Add("eyJ.synthetic.invalid")
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	validator, err := NewLocalValidator(privateKey.Public().(ed25519.PublicKey), func() time.Time { return now })
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = validator.Validate(raw, validConstraints())
	})
}
