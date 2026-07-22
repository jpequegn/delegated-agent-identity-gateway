.PHONY: check demo eval eval-expanded fmt fuzz run test vet

check: fmt vet test

fmt:
	@test -z "$$(gofmt -l .)"

vet:
	go vet ./...

test:
	go test ./...

run:
	go run ./cmd/gateway

demo:
	go run ./cmd/gateway demo --db gateway-demo.sqlite --report database-delete-denial.md

eval:
	go run ./cmd/gateway eval --trials 25

eval-expanded:
	go run ./cmd/gateway eval-expanded --trials 25 --output expanded-eval-artifacts

fuzz:
	go test -run=^$$ -fuzz=FuzzRequestNormalization -fuzztime=2s ./internal/gateway
	go test -run=^$$ -fuzz=FuzzTokenValidation -fuzztime=2s ./internal/issuer
