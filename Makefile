.PHONY: check demo eval fmt fuzz run test vet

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

fuzz:
	go test -run=^$$ -fuzz=FuzzRequestNormalization -fuzztime=2s ./internal/gateway
	go test -run=^$$ -fuzz=FuzzTokenValidation -fuzztime=2s ./internal/issuer
