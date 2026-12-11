GOIMPORTS ?= $(shell command -v goimports 2>/dev/null || echo $(shell go env GOPATH)/bin/goimports)

.PHONY: fmt
fmt:
	$(GOIMPORTS) -w -local github.com/BeatGlow/fs .

.PHONY: fmt-check
fmt-check:
	scripts/goimports-check.sh

.PHONY: tidy-check
tidy-check:
	scripts/check-go-mod-tidy.sh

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
	go test -run '^$$' -fuzz FuzzHeader -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzNegotiateResponse -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzFrameReader -fuzztime 30s -parallel 2 ./smb/internal/session
	go test -run '^$$' -fuzz FuzzCompound -fuzztime 30s -parallel 2 ./smb/internal/session
	go test -run '^$$' -fuzz FuzzDirectoryInfo -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzResponse -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzNegTokenResp -fuzztime 30s -parallel 2 ./internal/spnego
	go test -run '^$$' -fuzz FuzzHintMechs -fuzztime 30s -parallel 2 ./internal/spnego
	go test -run '^$$' -fuzz FuzzChallenge -fuzztime 30s -parallel 2 ./internal/ntlm
	go test -run '^$$' -fuzz FuzzAVPairs -fuzztime 30s -parallel 2 ./internal/ntlm
	go test -run '^$$' -fuzz FuzzIoctlResponse -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzTransform -fuzztime 30s -parallel 2 ./smb/internal/wire
	go test -run '^$$' -fuzz FuzzDecrypt -fuzztime 30s -parallel 2 ./smb/internal/smbcrypto
	go test -run '^$$' -fuzz FuzzOpen -fuzztime 30s -parallel 2 ./internal/ccm
	go test -run '^$$' -fuzz FuzzOpenURL -fuzztime 30s -parallel 2 ./smb
	go test -run '^$$' -fuzz FuzzPDU -fuzztime 30s -parallel 2 ./internal/dcerpc
	go test -run '^$$' -fuzz FuzzShareEnumResponse -fuzztime 30s -parallel 2 ./smb/internal/client
	go test -run '^$$' -fuzz FuzzAuthTokens -fuzztime 30s -parallel 2 ./smb/internal/smbtest
	go test -run '^$$' -fuzz FuzzFrame$$ -fuzztime 30s -parallel 2 ./smb/internal/smbtest
	go test -run '^$$' -fuzz FuzzTransform -fuzztime 30s -parallel 2 ./smb/internal/smbtest
	go test -run '^$$' -fuzz FuzzCCM -fuzztime 30s -parallel 2 ./smb/internal/smbtest
	go test -run '^$$' -fuzz FuzzRPC -fuzztime 30s -parallel 2 ./smb/internal/smbtest
	go test -run '^$$' -fuzz '^FuzzDIDL$$' -fuzztime 30s -parallel 2 ./upnp/internal/didl
	go test -run '^$$' -fuzz '^FuzzDuration$$' -fuzztime 30s -parallel 2 ./upnp/internal/didl
	go test -run '^$$' -fuzz '^FuzzProtocolInfo$$' -fuzztime 30s -parallel 2 ./upnp/internal/didl
	go test -run '^$$' -fuzz '^FuzzDescription$$' -fuzztime 30s -parallel 2 ./upnp/internal/desc
	go test -run '^$$' -fuzz '^FuzzSOAPResponse$$' -fuzztime 30s -parallel 2 ./upnp/internal/soap
	go test -run '^$$' -fuzz '^FuzzParseReply$$' -fuzztime 30s -parallel 2 ./ftp/internal/ctrl
	go test -run '^$$' -fuzz '^FuzzParsePASV$$' -fuzztime 30s -parallel 2 ./ftp/internal/data
	go test -run '^$$' -fuzz '^FuzzParseMLSD$$' -fuzztime 30s -parallel 2 ./ftp/internal/list
	go test -run '^$$' -fuzz '^FuzzParseList$$' -fuzztime 30s -parallel 2 ./ftp/internal/list
	go test -run '^$$' -fuzz '^FuzzParseMLSDLine$$' -fuzztime 30s -parallel 2 ./ftp/internal/list
	go test -run '^$$' -fuzz '^FuzzParseFeatures$$' -fuzztime 30s -parallel 2 ./ftp/internal/ctrl

.PHONY: check
check: fmt-check tidy-check pure-go vet lint race

.PHONY: hooks
hooks:
	pre-commit install

.PHONY: integration-up
integration-up:
	docker build -t beatglow/fs-nfs-ganesha:latest test/integration/ganesha
	docker rm -f fs-ganesha >/dev/null 2>&1 || true
	docker volume rm fs-ganesha-export 2>/dev/null || true
	docker volume create fs-ganesha-export
	docker run -d --privileged --name fs-ganesha -p 127.0.0.1:20490:2049/tcp -v fs-ganesha-export:/export beatglow/fs-nfs-ganesha:latest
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

.PHONY: webdav-up
webdav-up:
	docker build -t beatglow/fs-apache-webdav:latest test/integration/apache
	docker rm -f fs-apache >/dev/null 2>&1 || true
	docker run -d --name fs-apache -p 127.0.0.1:20080:80 beatglow/fs-apache-webdav:latest
	@echo "Waiting for Apache to be ready..."
	@for i in {1..60}; do \
		if curl -s -o /dev/null -X PROPFIND -H 'Depth: 0' http://127.0.0.1:20080/dav/; then \
			echo "Apache is ready!"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for Apache"; \
	docker logs fs-apache; \
	exit 1

.PHONY: webdav-down
webdav-down:
	docker stop fs-apache 2>/dev/null || true
	docker rm fs-apache 2>/dev/null || true

.PHONY: http-up
http-up:
	docker build -t beatglow/fs-nginx-http:latest test/integration/nginx
	docker rm -f fs-nginx >/dev/null 2>&1 || true
	docker run -d --name fs-nginx -p 127.0.0.1:20081:80 beatglow/fs-nginx-http:latest
	@echo "Waiting for nginx to be ready..."
	@for i in {1..60}; do \
		if curl -sf http://127.0.0.1:20081/json/ >/dev/null 2>&1; then \
			echo "nginx is ready!"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for nginx"; \
	docker logs fs-nginx; \
	exit 1

.PHONY: http-down
http-down:
	docker stop fs-nginx 2>/dev/null || true
	docker rm fs-nginx 2>/dev/null || true

.PHONY: sftp-up
sftp-up:
	docker build -t beatglow/fs-sftp:latest test/integration/sftp
	docker rm -f fs-sftp >/dev/null 2>&1 || true
	docker run -d --name fs-sftp -p 127.0.0.1:20022:22/tcp beatglow/fs-sftp:latest
	@echo "Waiting for SFTP server to be ready..."
	@for i in {1..60}; do \
		if ssh-keyscan -p 20022 127.0.0.1 > /dev/null 2>&1; then \
			echo "SFTP server is ready!"; \
			mkdir -p test/integration/sftp/known_hosts_dir; \
			ssh-keyscan -p 20022 127.0.0.1 > test/integration/sftp/known_hosts_dir/known_hosts 2>/dev/null; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for SFTP server"; \
	docker logs fs-sftp; \
	exit 1

.PHONY: sftp-down
sftp-down:
	docker stop fs-sftp 2>/dev/null || true
	docker rm fs-sftp 2>/dev/null || true
	rm -rf test/integration/sftp/known_hosts_dir

.PHONY: ftp-up
ftp-up:
	docker build -t beatglow/fs-vsftpd:latest test/integration/vsftpd
	docker build -t beatglow/fs-pureftpd:latest test/integration/pureftpd
	docker rm -f fs-vsftpd fs-pureftpd >/dev/null 2>&1 || true
	docker run -d --name fs-vsftpd -p 127.0.0.1:20021:21 -p 127.0.0.1:20990:990 \
		-p 127.0.0.1:21100-21119:21100-21119 beatglow/fs-vsftpd:latest
	docker run -d --name fs-pureftpd --cap-add DAC_READ_SEARCH --cap-add SYS_NICE \
		-p 127.0.0.1:20121:21 -p 127.0.0.1:21200-21209:21200-21209 beatglow/fs-pureftpd:latest
	@echo "Waiting for the FTP servers to be ready..."
	@for i in {1..60}; do \
		if curl -sf ftp://127.0.0.1:20021/hello.txt >/dev/null 2>&1 && \
			curl -sf ftp://127.0.0.1:20121/hello.txt >/dev/null 2>&1; then \
			echo "FTP servers are ready!"; \
			mkdir -p test/integration/ftp-certs; \
			docker cp fs-vsftpd:/etc/ssl/certs/ftp.crt test/integration/ftp-certs/vsftpd.crt; \
			docker cp fs-pureftpd:/etc/ssl/certs/ftp.crt test/integration/ftp-certs/pureftpd.crt; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for the FTP servers"; \
	docker logs fs-vsftpd; docker logs fs-pureftpd; \
	exit 1

.PHONY: ftp-down
ftp-down:
	docker rm -f fs-vsftpd fs-pureftpd 2>/dev/null || true
	rm -rf test/integration/ftp-certs

FTP_TEST_ENV = FTP_TEST_VSFTPD=127.0.0.1:20021 FTP_TEST_VSFTPD_IMPLICIT=127.0.0.1:20990 \
	FTP_TEST_PUREFTPD=127.0.0.1:20121 FTP_TEST_USER=test FTP_TEST_PASSWORD=test \
	FTP_TEST_CA=$(CURDIR)/test/integration/ftp-certs/vsftpd.crt:$(CURDIR)/test/integration/ftp-certs/pureftpd.crt

.PHONY: ftp-integration
ftp-integration: ftp-up
	@exit_code=0; \
	$(FTP_TEST_ENV) go test -tags integration -count=1 ./ftp/... || exit_code=$$?; \
	$(MAKE) ftp-down; \
	exit $$exit_code

# Samba for the smb package on 127.0.0.1:14450: public (guest), private
# (alice/alice), music (only alice can enter) and secure (alice, encrypted
# only) shares, and a second user bob/bob. SMB_MAX_PROTOCOL lowers server max
# protocol; SMB_SIGNING=mandatory makes the server require signing;
# SMB_ENCRYPT=required makes it require encryption with SMB_CIPHERS.
SMB_MAX_PROTOCOL ?=
SMB_SIGNING ?=
SMB_ENCRYPT ?=
SMB_CIPHERS ?=

.PHONY: smb-up
smb-up:
	docker build -t beatglow/fs-samba:latest test/integration/samba
	docker rm -f fs-samba >/dev/null 2>&1 || true
	docker run -d --name fs-samba -e SMB_MAX_PROTOCOL=$(SMB_MAX_PROTOCOL) -e SMB_SIGNING=$(SMB_SIGNING) -e SMB_ENCRYPT=$(SMB_ENCRYPT) -e SMB_CIPHERS=$(SMB_CIPHERS) -p 127.0.0.1:14450:445/tcp beatglow/fs-samba:latest
	@echo "Waiting for Samba to be ready..."
	@for i in {1..60}; do \
		if docker exec fs-samba bash -c ': </dev/tcp/127.0.0.1/445' >/dev/null 2>&1; then \
			echo "Samba is ready!"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for Samba"; \
	docker logs fs-samba; \
	exit 1

.PHONY: smb-down
smb-down:
	docker stop fs-samba 2>/dev/null || true
	docker rm fs-samba 2>/dev/null || true

# Runs the smb integration tests once per Samba server max protocol, once
# with server signing = mandatory, and with encryption required: AES-128-CCM
# on 3.0 and each cipher on 3.1.1. Each variant is
# protocol=dialect=signing=encrypt=cipher, with - for the default ciphers.
SMB_VARIANTS = SMB2_02=2.0.2=auto=default=- SMB2_10=2.1=auto=default=- \
	SMB3_00=3.0=auto=default=- SMB3_02=3.0.2=auto=default=- SMB3_11=3.1.1=auto=default=- \
	SMB3_11=3.1.1=mandatory=default=- SMB3_00=3.0=auto=required=AES-128-CCM \
	SMB3_11=3.1.1=auto=required=AES-128-CCM SMB3_11=3.1.1=auto=required=AES-128-GCM \
	SMB3_11=3.1.1=auto=required=AES-256-CCM SMB3_11=3.1.1=auto=required=AES-256-GCM

.PHONY: integration-smb
integration-smb:
	@exit_code=0; \
	for p in $(SMB_VARIANTS); do \
		proto=$$(echo $$p | cut -d= -f1); dialect=$$(echo $$p | cut -d= -f2); signing=$$(echo $$p | cut -d= -f3); \
		encrypt=$$(echo $$p | cut -d= -f4); cipher=$$(echo $$p | cut -d= -f5); \
		[ "$$cipher" = "-" ] && cipher=; \
		echo "== server max protocol = $$proto, signing = $$signing, encrypt = $$encrypt $$cipher"; \
		$(MAKE) smb-up SMB_MAX_PROTOCOL=$$proto SMB_SIGNING=$$signing SMB_ENCRYPT=$$encrypt SMB_CIPHERS=$$cipher >/dev/null || { exit_code=1; break; }; \
		SMB_TEST_ADDR=127.0.0.1:14450 SMB_TEST_CONTAINER=fs-samba SMB_TEST_MAX_DIALECT=$$dialect SMB_TEST_SIGNING=$$signing \
		SMB_TEST_ENCRYPT=$$encrypt SMB_TEST_CIPHER=$$cipher \
			go test -tags integration -count=1 -run '^TestIntegration' ./smb/... || exit_code=1; \
	done; \
	$(MAKE) smb-down; \
	exit $$exit_code

# Downloads the SMB spec PDFs into docs/smb/ms and docs/smb/opengroup (not
# committed; see docs/smb/README.md).
.PHONY: smb-specs
smb-specs:
	scripts/fetch-smb-specs.sh

# Checks against real SMB servers. Run by hand, never by automation:
#   SMB_LIVE_URLS=smb://nas/music,smb://volumio/ make live-smb
.PHONY: live-smb
live-smb:
	go test -tags live -count=1 -v -run '^TestLive' ./smb/

.PHONY: integration-all
integration-all: integration-up webdav-up http-up sftp-up smb-up ftp-up
	@exit_code=0; \
	NFS_TEST_ADDR=127.0.0.1:20490 NFS_TEST_EXPORT=/export \
	WEBDAV_TEST_URL=http://127.0.0.1:20080/dav/ \
	WEBDAV_TEST_AUTH_URL=http://127.0.0.1:20080/dav-auth/ \
	WEBDAV_TEST_DIGEST_URL=http://127.0.0.1:20080/dav-digest/ \
	HTTP_TEST_APACHE_URL=http://127.0.0.1:20080/index/ \
	HTTP_TEST_NGINX_JSON_URL=http://127.0.0.1:20081/json/ \
	HTTP_TEST_NGINX_XML_URL=http://127.0.0.1:20081/xml/ \
	HTTP_TEST_NGINX_HTML_URL=http://127.0.0.1:20081/html/ \
	SFTP_TEST_ADDR=127.0.0.1:20022 \
	SFTP_TEST_USER=test \
	SFTP_TEST_PASSWORD=test \
	SFTP_TEST_KEY=$(CURDIR)/test/integration/sftp/keys/test_ed25519 \
	SFTP_TEST_KNOWN_HOSTS=$(CURDIR)/test/integration/sftp/known_hosts_dir/known_hosts \
	SFTP_TEST_ROOT=/home/test/export \
	$(FTP_TEST_ENV) \
	SMB_TEST_ADDR=127.0.0.1:14450 SMB_TEST_CONTAINER=fs-samba \
	go test -tags integration -count=1 ./... || exit_code=$$?; \
	$(MAKE) integration-down webdav-down http-down sftp-down smb-down ftp-down; \
	exit $$exit_code

# End-to-end test of package discover inside a Docker network (multicast does
# not reach the host from Docker Desktop). Not part of integration-all.
DISCOVER_COMPOSE = docker compose -f test/integration/discover/compose.yml --profile wsd --profile netbios --profile run

.PHONY: discover-integration
discover-integration:
	$(DISCOVER_COMPOSE) build
	GOMAXPROCS=2 GOOS=linux GOARCH=$$(go env GOARCH) CGO_ENABLED=0 go test -c -tags integration -o test/integration/discover/discover.test ./discover/
	@exit_code=0; \
	$(DISCOVER_COMPOSE) up -d nfs dav sftp smb ftp avahi minidlna wsdd nmbd || exit_code=$$?; \
	if [ $$exit_code -eq 0 ]; then \
		sleep 10; \
		DISCOVER_TEST_WSD=1 DISCOVER_TEST_NETBIOS=1 $(DISCOVER_COMPOSE) run runner /discover.test -test.v -test.run TestDiscoverCompose || exit_code=$$?; \
	fi; \
	$(DISCOVER_COMPOSE) down; \
	exit $$exit_code
