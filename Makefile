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
	go test -run '^$$' -fuzz FuzzMountPath -fuzztime 30s -parallel 2 .
	go test -run '^$$' -fuzz FuzzDecoder -fuzztime 30s -parallel 2 ./internal/xdr
	go test -run '^$$' -fuzz FuzzParse -fuzztime 30s -parallel 2 ./internal/xdrgen
	go test -run '^$$' -fuzz FuzzCompoundReply -fuzztime 30s -parallel 2 ./nfs/internal/nfs4
	go test -run '^$$' -fuzz FuzzDecodeAttrs -fuzztime 30s -parallel 2 ./nfs/internal/nfs4
	go test -run '^$$' -fuzz FuzzReplyDecode -fuzztime 30s -parallel 2 ./internal/sunrpc
	go test -run '^$$' -fuzz FuzzDecode -fuzztime 30s -parallel 2 ./internal/urlopt

.PHONY: check
check: fmt-check pure-go vet lint race

.PHONY: hooks
hooks:
	pre-commit install

.PHONY: integration-up
integration-up:
	docker build -t personal/fs-nfs-ganesha:latest test/integration/ganesha
	docker volume rm fs-ganesha-export 2>/dev/null || true
	docker volume create fs-ganesha-export
	docker run -d --privileged --name fs-ganesha -p 127.0.0.1:20490:2049/tcp -v fs-ganesha-export:/export personal/fs-nfs-ganesha:latest
	@echo "Waiting for NFS-Ganesha to be ready..."
	@for i in {1..60}; do \
		if nc -z 127.0.0.1 20490 2>/dev/null; then \
			echo "NFS-Ganesha is ready!"; \
			sleep 6; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for NFS-Ganesha"; \
	docker logs fs-ganesha; \
	exit 1

.PHONY: integration-down
integration-down:
	docker stop fs-ganesha 2>/dev/null || true
	docker rm fs-ganesha 2>/dev/null || true
	docker volume rm fs-ganesha-export 2>/dev/null || true

.PHONY: integration
integration: integration-up
	@exit_code=0; \
	NFS_TEST_ADDR=127.0.0.1:20490 NFS_TEST_EXPORT=/export go test -tags integration -count=1 ./nfs/... || exit_code=$$?; \
	$(MAKE) integration-down; \
	exit $$exit_code
