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
	golangci-lint run --build-tags integration ./...

.PHONY: test
test:
	go test ./...

.PHONY: race
race:
	go test -race ./...

# Reports the coverage of every package and lists those below COVER_TARGET
# percent. It never fails. The profile goes to COVER_PROFILE, which .gitignore
# covers.
COVER_TARGET ?= 85
COVER_PROFILE ?= coverage.out

.PHONY: cover
cover:
	scripts/cover.sh $(COVER_TARGET) $(COVER_PROFILE)

.PHONY: generate
generate:
	go generate ./...

# FUZZ_TARGETS lists every fuzz function as "dir:Name", found in the test
# files, so a new one is run without editing this file. Go runs one fuzz
# target per invocation.
FUZZTIME ?= 30s
FUZZ_TARGETS := $(sort $(shell grep -rHo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*' . | sed -E 's|^(.*)/[^/:]*:func (Fuzz[A-Za-z0-9_]*)$$|\1:\2|'))

define fuzz_one
go test -run '^$$' -fuzz '^$(word 2,$(subst :, ,$(1)))$$' -fuzztime $(FUZZTIME) -parallel 2 $(word 1,$(subst :, ,$(1)))

endef

.PHONY: fuzz
fuzz:
	$(foreach t,$(FUZZ_TARGETS),$(call fuzz_one,$(t)))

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
	docker run -d --privileged --name fs-ganesha -p 127.0.0.1:20490:2049/tcp -p 127.0.0.1:20111:111/tcp -p 127.0.0.1:20048:20048/tcp -v fs-ganesha-export:/export beatglow/fs-nfs-ganesha:latest
	@echo "Waiting for NFS-Ganesha to be ready..."
	@for i in {1..60}; do \
		if docker logs fs-ganesha 2>&1 | grep -q 'NFS SERVER INITIALIZED'; then \
			echo "NFS-Ganesha is ready!"; \
			sleep 2; \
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
	NFS_TEST_ADDR=127.0.0.1:20490 NFS_TEST_MOUNTPORT=20048 NFS_TEST_EXPORT=/export go test -tags integration -count=1 ./nfs/... || exit_code=$$?; \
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

# Scenario containers for package webdav: a dedicated Apache that the restart test
# restarts (port 20083) and SabreDAV on the PHP built-in server (port 20084).
# Needs the image from webdav-up.
.PHONY: webdav-scenarios-up
webdav-scenarios-up:
	docker build -t beatglow/fs-apache-webdav-restart:latest test/integration/webdav-restart
	docker build -t beatglow/fs-sabredav:latest test/integration/sabredav
	docker rm -f fs-apache-restart fs-sabredav >/dev/null 2>&1 || true
	docker run -d --name fs-apache-restart -p 127.0.0.1:20083:80 beatglow/fs-apache-webdav-restart:latest
	docker run -d --name fs-sabredav -p 127.0.0.1:20084:80 beatglow/fs-sabredav:latest
	@echo "Waiting for the WebDAV scenario servers..."
	@for port in 20083 20084; do \
		ok=; \
		for i in {1..90}; do \
			if curl -s -o /dev/null -X PROPFIND -H "Depth: 0" http://127.0.0.1:$$port/dav/; then ok=1; break; fi; \
			sleep 1; \
		done; \
		if [ -z "$$ok" ]; then echo "Timeout waiting for port $$port"; docker logs fs-apache-restart; docker logs fs-sabredav; exit 1; fi; \
	done; \
	echo "Scenario servers are ready!"

.PHONY: webdav-scenarios-down
webdav-scenarios-down:
	docker rm -f fs-apache-restart fs-sabredav >/dev/null 2>&1 || true

# webdav-up plus the scenario containers, then every webdav integration test.
.PHONY: webdav-integration
webdav-integration: webdav-up webdav-scenarios-up
	@exit_code=0; \
	WEBDAV_TEST_URL=http://127.0.0.1:20080/dav/ \
	WEBDAV_TEST_AUTH_URL=http://127.0.0.1:20080/dav-auth/ \
	WEBDAV_TEST_DIGEST_URL=http://127.0.0.1:20080/dav-digest/ \
	WEBDAV_TEST_RESTART_URL=http://127.0.0.1:20083/dav/ \
	WEBDAV_TEST_RESTART_CONTAINER=fs-apache-restart \
	WEBDAV_TEST_SABRE_URL=http://127.0.0.1:20084/dav/ \
	WEBDAV_TEST_SABRE_AUTH_URL=http://127.0.0.1:20084/dav-auth/ \
	go test -tags integration -count=1 ./webdav/... || exit_code=$$?; \
	$(MAKE) webdav-scenarios-down webdav-down; \
	exit $$exit_code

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

# HTTP index-page variants: nginx with autoindex_exact_size off, Caddy,
# Python http.server, two lighttpd versions and OpenLiteSpeed, on 127.0.0.1:20082,
# 20085-20088 and 20095.
HTTP_VARIANTS_COMPOSE = docker compose -f test/integration/httpvariants/compose.yml
HTTP_VARIANTS_ENV = HTTP_TEST_NGINX_INEXACT_URL=http://127.0.0.1:20085/pub/ \
	HTTP_TEST_CADDY_URL=http://127.0.0.1:20086/ \
	HTTP_TEST_PYTHON_URL=http://127.0.0.1:20087/ \
	HTTP_TEST_LIGHTTPD_URL=http://127.0.0.1:20088/ \
	HTTP_TEST_LIGHTTPD_NEW_URL=http://127.0.0.1:20095/ \
	HTTP_TEST_LITESPEED_URL=http://127.0.0.1:20082/pub/

.PHONY: http-variants-up
http-variants-up:
	$(HTTP_VARIANTS_COMPOSE) up -d --build
	@echo "Waiting for the HTTP variants..."
	@for port in 20082/pub/ 20085/pub/ 20086/ 20087/ 20088/ 20095/; do \
		ok=; \
		for i in {1..60}; do \
			if curl -sf -o /dev/null http://127.0.0.1:$$port; then ok=1; break; fi; \
			sleep 1; \
		done; \
		if [ -z "$$ok" ]; then \
			echo "Timeout waiting for http://127.0.0.1:$$port"; \
			$(HTTP_VARIANTS_COMPOSE) logs; \
			exit 1; \
		fi; \
	done; \
	echo "HTTP variants are ready!"

.PHONY: http-variants-down
http-variants-down:
	$(HTTP_VARIANTS_COMPOSE) down --remove-orphans

# Apache and nginx index pages plus the variants. Start-up of a missing
# server fails the target, so a skipped variant cannot pass unnoticed.
.PHONY: http-integration
http-integration: http-up webdav-up http-variants-up
	@exit_code=0; \
	HTTP_TEST_APACHE_URL=http://127.0.0.1:20080/index/ \
	HTTP_TEST_NGINX_JSON_URL=http://127.0.0.1:20081/json/ \
	HTTP_TEST_NGINX_XML_URL=http://127.0.0.1:20081/xml/ \
	HTTP_TEST_NGINX_HTML_URL=http://127.0.0.1:20081/html/ \
	$(HTTP_VARIANTS_ENV) \
	go test -tags integration -count=1 ./http/... || exit_code=$$?; \
	$(MAKE) http-down webdav-down http-variants-down; \
	exit $$exit_code

# Re-record http/internal/index/testdata/real_*. Start the containers first:
#   make http-up webdav-up http-variants-up
.PHONY: http-fixtures
http-fixtures:
	$(HTTP_VARIANTS_ENV) scripts/capture-http-fixtures.sh

# The Caddy variant tests against Caddy 1.0.5 (fs-caddy1, 127.0.0.1:20089),
# which is built from source and so is left out of http-variants-up.
.PHONY: http-caddy1-integration
http-caddy1-integration:
	$(HTTP_VARIANTS_COMPOSE) --profile caddy1 up -d --build caddy1
	@exit_code=0; \
	for i in $$(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:20089/ && break; sleep 1; done; \
	HTTP_TEST_CADDY_URL=http://127.0.0.1:20089/ \
	go test -tags integration -count=1 -run '^TestIntegration_Variants' ./http/ || exit_code=$$?; \
	$(HTTP_VARIANTS_COMPOSE) --profile caddy1 rm --stop --force caddy1; \
	exit $$exit_code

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

# Two extra containers, never touched by the other targets:
#   fs-sftp-restart  127.0.0.1:20023  same image as fs-sftp; the tests restart it
#   fs-sftp-limits   127.0.0.1:20024  sshd with the external sftp-server -l VERBOSE -P limits
# The limits image is built on beatglow/fs-sftp:latest, so that is rebuilt first.
.PHONY: sftp-scenarios-up
sftp-scenarios-up:
	docker build -t beatglow/fs-sftp:latest test/integration/sftp
	docker build -t beatglow/fs-sftp-limits:latest test/integration/sftp-limits
	docker rm -f fs-sftp-restart fs-sftp-limits >/dev/null 2>&1 || true
	docker run -d --name fs-sftp-restart -p 127.0.0.1:20023:22/tcp beatglow/fs-sftp:latest
	docker run -d --name fs-sftp-limits -p 127.0.0.1:20024:22/tcp beatglow/fs-sftp-limits:latest
	@echo "Waiting for the SFTP scenario servers to be ready..."
	@mkdir -p test/integration/sftp/known_hosts_dir; \
	: > test/integration/sftp/known_hosts_dir/scenarios_known_hosts; \
	for port in 20023 20024; do \
		ok=0; \
		for i in $$(seq 1 60); do \
			if ssh-keyscan -p $$port 127.0.0.1 > /dev/null 2>&1; then \
				ssh-keyscan -p $$port 127.0.0.1 >> test/integration/sftp/known_hosts_dir/scenarios_known_hosts 2>/dev/null; \
				ok=1; break; \
			fi; \
			sleep 1; \
		done; \
		if [ $$ok = 0 ]; then \
			echo "Timeout waiting for the SFTP scenario server on port $$port"; \
			docker logs fs-sftp-restart; docker logs fs-sftp-limits; \
			exit 1; \
		fi; \
	done; \
	echo "SFTP scenario servers are ready!"

.PHONY: sftp-scenarios-down
sftp-scenarios-down:
	docker stop fs-sftp-restart fs-sftp-limits 2>/dev/null || true
	docker rm fs-sftp-restart fs-sftp-limits 2>/dev/null || true
	rm -f test/integration/sftp/known_hosts_dir/scenarios_known_hosts

# The whole SFTP package with the scenarios: server restart mid-read, the
# sftp-server limits case and the throughput smoke test (SFTP_TEST_THROUGHPUT=1).
# Tears all three containers down when it ends, pass or fail.
.PHONY: sftp-integration
sftp-integration: sftp-up sftp-scenarios-up
	@exit_code=0; \
	SFTP_TEST_ADDR=127.0.0.1:20022 \
	SFTP_TEST_USER=test \
	SFTP_TEST_PASSWORD=test \
	SFTP_TEST_KEY=$(CURDIR)/test/integration/sftp/keys/test_ed25519 \
	SFTP_TEST_KNOWN_HOSTS=$(CURDIR)/test/integration/sftp/known_hosts_dir/known_hosts \
	SFTP_TEST_ROOT=/home/test/export \
	SFTP_TEST_RESTART_ADDR=127.0.0.1:20023 \
	SFTP_TEST_RESTART_CONTAINER=fs-sftp-restart \
	SFTP_TEST_LIMITS_ADDR=127.0.0.1:20024 \
	SFTP_TEST_SCENARIO_KNOWN_HOSTS=$(CURDIR)/test/integration/sftp/known_hosts_dir/scenarios_known_hosts \
	SFTP_TEST_THROUGHPUT=1 \
	go test -tags integration -count=1 ./sftp/... || exit_code=$$?; \
	$(MAKE) sftp-scenarios-down sftp-down; \

# Non-OpenSSH SFTP servers: ProFTPD with mod_sftp on 20025 and SFTPGo on 20026.
# Both use user test / password test, the key of the OpenSSH fixture and the
# shared test tree. Each server's host keys go to its own known_hosts_dir.
# Not part of integration-all.
.PHONY: sftp-compat-up
sftp-compat-up:
	docker build -f test/integration/sftp-proftpd/Dockerfile -t beatglow/fs-sftp-proftpd:latest test/integration
	docker build -f test/integration/sftp-sftpgo/Dockerfile -t beatglow/fs-sftp-sftpgo:latest test/integration
	docker rm -f fs-sftp-proftpd fs-sftp-sftpgo >/dev/null 2>&1 || true
	docker run -d --name fs-sftp-proftpd -p 127.0.0.1:20025:2222/tcp beatglow/fs-sftp-proftpd:latest
	docker run -d --name fs-sftp-sftpgo -p 127.0.0.1:20026:2022/tcp beatglow/fs-sftp-sftpgo:latest
	@echo "Waiting for the SFTP servers to be ready..."
	@for spec in proftpd:20025 sftpgo:20026; do \
		name=$${spec%%:*}; port=$${spec#*:}; \
		ready=0; \
		for i in $$(seq 1 60); do \
			if ssh-keyscan -p $$port 127.0.0.1 2>/dev/null | grep -q .; then \
				mkdir -p test/integration/sftp-$$name/known_hosts_dir; \
				ssh-keyscan -p $$port 127.0.0.1 > test/integration/sftp-$$name/known_hosts_dir/known_hosts 2>/dev/null; \
				echo "$$name is ready!"; \
				ready=1; \
				break; \
			fi; \
			sleep 1; \
		done; \
		if [ $$ready -ne 1 ]; then \
			echo "Timeout waiting for $$name"; \
			docker logs fs-sftp-$$name; \
			exit 1; \
		fi; \
	done

.PHONY: sftp-compat-down
sftp-compat-down:
	docker stop fs-sftp-proftpd fs-sftp-sftpgo 2>/dev/null || true
	docker rm fs-sftp-proftpd fs-sftp-sftpgo 2>/dev/null || true
	rm -rf test/integration/sftp-proftpd/known_hosts_dir test/integration/sftp-sftpgo/known_hosts_dir

# Runs the SFTP integration tests once against each non-OpenSSH server and
# stops the servers afterwards. Not part of integration-all.
.PHONY: integration-sftp-compat
integration-sftp-compat:
	@exit_code=0; \
	$(MAKE) sftp-compat-up || exit_code=$$?; \
	if [ $$exit_code -eq 0 ]; then \
		for spec in proftpd:20025:0:/home/test/export sftpgo:20026:1:/; do \
			name=$${spec%%:*}; rest=$${spec#*:}; port=$${rest%%:*}; rest=$${rest#*:}; \
			confined=$${rest%%:*}; root=$${rest#*:}; \
			echo "== SFTP server $$name on port $$port"; \
			SFTP_TEST_ADDR=127.0.0.1:$$port \
			SFTP_TEST_USER=test \
			SFTP_TEST_PASSWORD=test \
			SFTP_TEST_KEY=$(CURDIR)/test/integration/sftp/keys/test_ed25519 \
			SFTP_TEST_KNOWN_HOSTS=$(CURDIR)/test/integration/sftp-$$name/known_hosts_dir/known_hosts \
			SFTP_TEST_ROOT=$$root \
			SFTP_TEST_CONFINED_LINKS=$$confined \
			go test -tags integration -count=1 -run '^TestIntegration' ./sftp/ || exit_code=$$?; \
		done; \
	fi; \
	$(MAKE) sftp-compat-down; \
	exit $$exit_code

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

# vsftpd variants for make ftp-scenarios: fs-vsftpd-noreuse (20221, passive 21300-21309), fs-vsftpd-pasvaddr
# (20222, 21310-21319), fs-vsftpd-restart (20223, 21320-21329).

.PHONY: ftp-variants-up
ftp-variants-up:
	docker build -t beatglow/fs-vsftpd:latest test/integration/vsftpd
	docker build -t beatglow/fs-vsftpd-noreuse:latest --build-arg CONF=noreuse.conf test/integration/vsftpd-variants
	docker build -t beatglow/fs-vsftpd-pasvaddr:latest --build-arg CONF=pasvaddr.conf test/integration/vsftpd-variants
	docker build -t beatglow/fs-vsftpd-restart:latest --build-arg CONF=restart.conf test/integration/vsftpd-variants
	docker rm -f fs-vsftpd-noreuse fs-vsftpd-pasvaddr fs-vsftpd-restart >/dev/null 2>&1 || true
	docker run -d --name fs-vsftpd-noreuse -p 127.0.0.1:20221:21 \
		-p 127.0.0.1:21300-21309:21300-21309 beatglow/fs-vsftpd-noreuse:latest
	docker run -d --name fs-vsftpd-pasvaddr -p 127.0.0.1:20222:21 \
		-p 127.0.0.1:21310-21319:21310-21319 beatglow/fs-vsftpd-pasvaddr:latest
	docker run -d --name fs-vsftpd-restart -p 127.0.0.1:20223:21 \
		-p 127.0.0.1:21320-21329:21320-21329 beatglow/fs-vsftpd-restart:latest
	@echo "Waiting for the FTP variant servers to be ready..."
	@for i in {1..60}; do \
		if curl -sf ftp://127.0.0.1:20221/hello.txt >/dev/null 2>&1 && \
			curl -sf ftp://127.0.0.1:20222/hello.txt >/dev/null 2>&1 && \
			curl -sf ftp://127.0.0.1:20223/hello.txt >/dev/null 2>&1; then \
			echo "FTP variant servers are ready!"; \
			mkdir -p test/integration/ftp-certs; \
			docker cp fs-vsftpd-noreuse:/etc/ssl/certs/ftp.crt test/integration/ftp-certs/vsftpd-noreuse.crt; \
			docker cp fs-vsftpd-pasvaddr:/etc/ssl/certs/ftp.crt test/integration/ftp-certs/vsftpd-pasvaddr.crt; \
			docker cp fs-vsftpd-restart:/etc/ssl/certs/ftp.crt test/integration/ftp-certs/vsftpd-restart.crt; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for the FTP variant servers"; \
	docker logs fs-vsftpd-noreuse; docker logs fs-vsftpd-pasvaddr; docker logs fs-vsftpd-restart; \
	exit 1

.PHONY: ftp-variants-down
ftp-variants-down:
	docker rm -f fs-vsftpd-noreuse fs-vsftpd-pasvaddr fs-vsftpd-restart 2>/dev/null || true
	rm -f test/integration/ftp-certs/vsftpd-noreuse.crt test/integration/ftp-certs/vsftpd-pasvaddr.crt \
		test/integration/ftp-certs/vsftpd-restart.crt

FTP_VARIANTS_ENV = FTP_TEST_VSFTPD_NOREUSE=127.0.0.1:20221 FTP_TEST_VSFTPD_PASVADDR=127.0.0.1:20222 \
	FTP_TEST_VSFTPD_RESTART=127.0.0.1:20223 FTP_TEST_RESTART_CONTAINER=fs-vsftpd-restart \
	FTP_TEST_VARIANTS_CA=$(CURDIR)/test/integration/ftp-certs/vsftpd-noreuse.crt:$(CURDIR)/test/integration/ftp-certs/vsftpd-pasvaddr.crt:$(CURDIR)/test/integration/ftp-certs/vsftpd-restart.crt

# The stock servers and the variants. The restart scenario restarts only
# fs-vsftpd-restart, which no other test uses.
.PHONY: ftp-scenarios
ftp-scenarios: ftp-up ftp-variants-up
	@exit_code=0; \
	$(FTP_TEST_ENV) $(FTP_VARIANTS_ENV) go test -tags integration -count=1 ./ftp/... || exit_code=$$?; \
	$(MAKE) ftp-variants-down ftp-down; \
	exit $$exit_code

# MiniDLNA for the upnp package on 127.0.0.1:20200 (container fs-minidlna), with
# the generated library of test/integration/minidlna. The rescan test copies a
# file into the container with docker exec.
UPNP_TEST_ENV = UPNP_TEST_MINIDLNA_URL=http://127.0.0.1:20200/rootDesc.xml \
	UPNP_TEST_MINIDLNA_CONTAINER=fs-minidlna

.PHONY: upnp-up
upnp-up:
	docker build -t beatglow/fs-minidlna:latest test/integration/minidlna
	docker rm -f fs-minidlna >/dev/null 2>&1 || true
	docker run -d --name fs-minidlna -p 127.0.0.1:20200:8200/tcp beatglow/fs-minidlna:latest
	@echo "Waiting for MiniDLNA to be ready..."
	@for i in {1..60}; do \
		if curl -sf http://127.0.0.1:20200/rootDesc.xml >/dev/null 2>&1; then \
			echo "MiniDLNA is ready (the tests wait for the library scan)!"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for MiniDLNA"; \
	docker logs fs-minidlna; \
	exit 1

.PHONY: upnp-down
upnp-down:
	docker stop fs-minidlna 2>/dev/null || true
	docker rm fs-minidlna 2>/dev/null || true

.PHONY: upnp-integration
upnp-integration: upnp-up
	@exit_code=0; \
	$(UPNP_TEST_ENV) go test -tags integration -count=1 ./upnp/... || exit_code=$$?; \
	$(MAKE) upnp-down; \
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


# Samba with server min protocol raised, on 127.0.0.1:14451 as fs-samba-min, so it
# can run beside fs-samba. The image adds a wrapper entrypoint to beatglow/fs-samba
# (built by smb-up). SMB_MIN_PROTOCOL and SMB_MAX_PROTOCOL set the server window.
SMB_MIN_PROTOCOL ?=

.PHONY: smb-min-up
smb-min-up:
	docker build -t beatglow/fs-samba:latest test/integration/samba
	docker build -t beatglow/fs-samba-minproto:latest test/integration/samba-minproto
	docker rm -f fs-samba-min >/dev/null 2>&1 || true
	docker run -d --name fs-samba-min -e SMB_MIN_PROTOCOL=$(SMB_MIN_PROTOCOL) -e SMB_MAX_PROTOCOL=$(SMB_MAX_PROTOCOL) -p 127.0.0.1:14451:445/tcp beatglow/fs-samba-minproto:latest
	@echo "Waiting for Samba (min protocol) to be ready..."
	@for i in {1..60}; do \
		if docker exec fs-samba-min bash -c ': </dev/tcp/127.0.0.1/445' >/dev/null 2>&1; then \
			echo "Samba is ready!"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Timeout waiting for Samba"; \
	docker logs fs-samba-min; \
	exit 1

.PHONY: smb-min-down
smb-min-down:
	docker stop fs-samba-min 2>/dev/null || true
	docker rm fs-samba-min 2>/dev/null || true

# Runs the min protocol scenarios once per server window. Each variant is
# minproto=maxproto=mindialect=maxdialect.
SMB_MIN_VARIANTS = SMB3_11=SMB3_11=3.1.1=3.1.1 SMB3_00=SMB3_02=3.0=3.0.2 SMB2_10=SMB3_11=2.1=3.1.1

.PHONY: integration-smb-min
integration-smb-min:
	@exit_code=0; \
	for p in $(SMB_MIN_VARIANTS); do \
		minp=$$(echo $$p | cut -d= -f1); maxp=$$(echo $$p | cut -d= -f2); \
		mind=$$(echo $$p | cut -d= -f3); maxd=$$(echo $$p | cut -d= -f4); \
		echo "== server min protocol = $$minp, max protocol = $$maxp"; \
		$(MAKE) smb-min-up SMB_MIN_PROTOCOL=$$minp SMB_MAX_PROTOCOL=$$maxp >/dev/null || { exit_code=1; break; }; \
		SMB_TEST_ADDR=127.0.0.1:14451 SMB_TEST_MIN_DIALECT=$$mind SMB_TEST_MAX_DIALECT=$$maxd \
			go test -tags integration -count=1 -run '^TestIntegrationMinProtocol' ./smb/... || exit_code=1; \
	done; \
	$(MAKE) smb-min-down; \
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
	go test -tags live -count=1 -v -run '^TestLive' -skip '^TestLiveBench$$' ./smb/

# Walk and tag-read timings on real SMB servers (TestLiveBench). Run by hand:
#   SMB_LIVE_URLS=smb://nas/media/music/artist SMB_LIVE_BENCH=300 make live-smb-bench
.PHONY: live-smb-bench
live-smb-bench:
	SMB_LIVE_BENCH=$${SMB_LIVE_BENCH:-1} go test -tags live -count=1 -v -timeout 30m -run '^TestLiveBench$$' ./smb/

# Compares SHA-256 sums of the same files over several protocols. Run by hand:
#   LIVE_SUM_URLS="nfs://nas/export sftp://user@nas/export smb://user@nas/share" \
#   LIVE_SUM_FILES="$$(cat files.txt)" make live-sums
.PHONY: live-sums
live-sums:
	go test -tags live -count=1 -v -timeout 30m -run '^TestLiveSums$$' ./all/

.PHONY: integration-all
integration-all: integration-up webdav-up http-up sftp-up smb-up ftp-up
	@exit_code=0; \
	NFS_TEST_ADDR=127.0.0.1:20490 NFS_TEST_MOUNTPORT=20048 NFS_TEST_EXPORT=/export \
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
	echo "== Samba accepting only SMB 3.1.1"; \
	$(MAKE) smb-min-up SMB_MIN_PROTOCOL=SMB3_11 SMB_MAX_PROTOCOL=SMB3_11 >/dev/null || exit_code=1; \
	SMB_TEST_ADDR=127.0.0.1:14451 SMB_TEST_MIN_DIALECT=3.1.1 SMB_TEST_MAX_DIALECT=3.1.1 \
		go test -tags integration -count=1 -run '^TestIntegrationMinProtocol' ./smb/ || exit_code=1; \
	$(MAKE) smb-min-down; \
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
