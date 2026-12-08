GOIMPORTS ?= $(shell command -v goimports 2>/dev/null || echo $(shell go env GOPATH)/bin/goimports)

.PHONY: fmt
fmt:
	$(GOIMPORTS) -w -local personal/fs .

.PHONY: fmt-check
fmt-check:
	scripts/goimports-check.sh

.PHONY: pure-go
pure-go:
	scripts/check-pure-go.sh

.PHONY: vet
vet:
	go vet ./...

.PHONY: lint
lint:
	golangci-lint run ./...

.PHONY: test
test:
	go test ./...

.PHONY: race
race:
	go test -race ./...

.PHONY: generate
generate:
	go generate ./...

.PHONY: fuzz
fuzz:
	go test -run '^$$' -fuzz FuzzMountPath -fuzztime 30s .
	go test -run '^$$' -fuzz FuzzDecoder -fuzztime 30s ./internal/xdr
	go test -run '^$$' -fuzz FuzzParse -fuzztime 30s ./internal/xdrgen
	go test -run '^$$' -fuzz FuzzCompoundReply -fuzztime 30s ./nfs/internal/nfs4

.PHONY: check
check: fmt-check pure-go vet lint test race

.PHONY: hooks
hooks:
	pre-commit install
