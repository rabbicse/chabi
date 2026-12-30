# Chabi developer tasks. Run `make help` for a list.
# Run from this directory (src/), or from the repository root with `make -C src <task>`.
SHELL := /bin/sh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
MODULES := . cache/redis store/mongodb opaque webauthn transport/graphql transport/grpc cmd/chabi adapters/gin tests ../sdk/go
EXAMPLES := ../examples/golang/standard-library ../examples/golang/gin ../examples/golang/pkce ../examples/fullstack/api

.PHONY: help build run test test-unit test-integration test-functional test-e2e test-browser test-interop test-sdk-go test-sdk-typescript test-sdk-python smoke test-race cover fuzz vet fmt fmt-check check-deps lint-openapi proto vuln check docker clean

help: ## Show this help
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-18s %s\n", $$1, $$2}'

build: ## Build the server binary into src/bin/chabi
	cd cmd/chabi && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o ../../bin/chabi .

run: build ## Run the server with SQLite in ./data
	./bin/chabi serve

test: ## Run all tests in every module
	@for m in $(MODULES); do echo "== $$m"; (cd $$m && go test -count=1 ./...) || exit 1; done

# The test levels are described in ../docs/testing.md.
UNIT_PKGS := ./internal/access/... ./internal/cache/... ./internal/config/... ./internal/domain/... ./internal/mailer/... ./internal/ratelimit/... ./internal/security/... ./internal/server/... ./internal/service/... ./internal/store/cached/... ./jwt/... ./guard/...

# End-to-end tests that need a database server or Redis.
SERVICE_E2E := ^Test(InstancesShareState(MySQL|MongoDB)?|RedisWithEachDatabase|RateLimitIsSharedThroughRedis|StartsWhileRedisIsDown)$$

test-unit: ## Unit tests: core packages, the OPAQUE module, the WebAuthn module, the Gin adapter and the SMTP protocol test (-race)
	go test -count=1 -race $(UNIT_PKGS)
	cd opaque && go test -count=1 -race ./...
	cd webauthn && go test -count=1 -race ./...
	cd adapters/gin && go test -count=1 -race ./...

test-integration: ## Memory store, Redis, MongoDB, cmd/chabi and the two-instance tests; needs PostgreSQL, PgBouncer, MySQL, MongoDB and Redis
	@missing=""; \
	[ -n "$$CHABI_TEST_POSTGRES_DSN" ] || missing="$$missing CHABI_TEST_POSTGRES_DSN"; \
	[ -n "$$CHABI_TEST_PGBOUNCER_DSN" ] || missing="$$missing CHABI_TEST_PGBOUNCER_DSN"; \
	[ -n "$$CHABI_TEST_MYSQL_DSN" ] || missing="$$missing CHABI_TEST_MYSQL_DSN"; \
	[ -n "$$CHABI_TEST_MONGODB_DSN" ] || missing="$$missing CHABI_TEST_MONGODB_DSN"; \
	[ -n "$$CHABI_TEST_REDIS_URL" ] || missing="$$missing CHABI_TEST_REDIS_URL"; \
	if [ -n "$$missing" ]; then echo "test-integration: set$$missing first (see docs/testing.md)" >&2; exit 2; fi; \
	export CHABI_TEST_REQUIRE_SERVICES=1; \
	go test -count=1 -race ./internal/store/memory/ && \
	(cd cache/redis && go test -count=1 -race ./...) && \
	(cd store/mongodb && go test -count=1 -race -timeout 20m ./...) && \
	(cd cmd/chabi && go test -count=1 -race -timeout 20m ./...) && \
	(cd tests && go test -count=1 -race -run '$(SERVICE_E2E)' ./e2e/)

test-functional: ## HTTP API, GraphQL and gRPC tests (-race)
	go test -count=1 -race ./internal/httpapi/
	cd transport/graphql && go test -count=1 -race ./...
	cd transport/grpc && go test -count=1 -race ./...

test-e2e: ## Smoke packages and end-to-end tests against real processes (everything in tests/ that needs no database server or Redis)
	cd tests && go test -count=1 -race -skip '$(SERVICE_E2E)' ./...

test-browser: ## Browser tests of the full-stack example (needs Node.js, npm ci and the app on localhost:3000)
	@if ! command -v node >/dev/null 2>&1; then echo "test-browser: Node.js is not installed" >&2; exit 2; fi; \
	if [ ! -x ../examples/fullstack/e2e/node_modules/.bin/playwright ]; then echo "test-browser: packages are not installed; run npm ci in examples/fullstack/e2e" >&2; exit 2; fi; \
	if ! curl -fsS -o /dev/null --max-time 5 http://localhost:3000/ 2>/dev/null; then echo "test-browser: the full-stack example is not answering on localhost:3000; start it first (see docs/testing.md)" >&2; exit 2; fi; \
	cd ../examples/fullstack/e2e && npm test

test-interop: ## OPAQUE interop: the TypeScript client (Node + WASM) against real server processes and the Go client (needs Node.js 22 and npm)
	@command -v node >/dev/null 2>&1 || { echo "test-interop: Node.js is not installed" >&2; exit 2; }
	cd ../sdk/typescript/opaque && npm ci && npm run build && npm test
	cd tests && CHABI_TEST_OPAQUE_SDK=$(abspath ../sdk/typescript/opaque) go test -count=1 -race -v -run '^TestOPAQUEInterop$$' ./e2e/

test-sdk-go: ## Go SDK: format, vet (also with the tag live) and tests (-race); not published
	@out="$$(gofmt -l ../sdk/go)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi
	cd ../sdk/go && go vet ./... && go vet -tags live ./... && go test -count=1 -race ./...

test-sdk-typescript: ## TypeScript SDK: build, unit tests, type checks, version check and pack check (needs Node.js 22 and npm; not published)
	@command -v node >/dev/null 2>&1 || { echo "test-sdk-typescript: Node.js is not installed" >&2; exit 2; }
	cd ../sdk/typescript/sdk && npm ci && npm run build && npm test && npm run typecheck && \
		node scripts/check-version.mjs "$$(node -p 'require("./package.json").version')" && node scripts/pack-check.mjs

test-sdk-python: ## Python SDK: unit tests, type check and the wheel check (needs Python 3.10+; not published)
	@command -v python3 >/dev/null 2>&1 || { echo "test-sdk-python: python3 is not installed" >&2; exit 2; }
	cd ../sdk/python/sdk && python3 -m venv .venv && . .venv/bin/activate && pip install -q -r requirements-dev.txt \
	  && PYTHONPATH=src python -m unittest discover -s tests -t . && mypy --strict src && python scripts/wheel_check.py

smoke: ## Smoke-test a running server; needs SMOKE_URL, SMOKE_GRPC_ADDR, SMOKE_VERSION, SMOKE_ISSUER
	@set -f; missing=""; \
	[ -n "$$SMOKE_URL" ] || missing="$$missing SMOKE_URL"; \
	[ -n "$$SMOKE_VERSION" ] || missing="$$missing SMOKE_VERSION"; \
	[ -n "$$SMOKE_ISSUER" ] || missing="$$missing SMOKE_ISSUER"; \
	case " $$SMOKE_ARGS " in *" -grpc=false "*|*" --grpc=false "*) ;; *) [ -n "$$SMOKE_GRPC_ADDR" ] || missing="$$missing SMOKE_GRPC_ADDR";; esac; \
	if [ -n "$$missing" ]; then echo "smoke: set$$missing first (see docs/testing.md)" >&2; exit 2; fi; \
	cd tests && go run ./cmd/smoke -url "$$SMOKE_URL" -grpc-addr "$$SMOKE_GRPC_ADDR" -version "$$SMOKE_VERSION" -issuer "$$SMOKE_ISSUER" $$SMOKE_ARGS

test-race: ## Run all tests with the race detector
	@for m in $(MODULES); do echo "== $$m"; (cd $$m && go test -count=1 -race ./...) || exit 1; done

cover: ## Write coverage.out and print total coverage of the core module
	go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

fuzz: ## Fuzz the token parser and password verifier for 30s each
	go test -run '^$$' -fuzz FuzzVerify -fuzztime 30s ./jwt/
	go test -run '^$$' -fuzz FuzzPasswordVerify -fuzztime 30s ./internal/security/

vet: ## Run go vet in every module and example
	@for m in $(MODULES) $(EXAMPLES); do (cd $$m && go vet ./...) || exit 1; done

fmt: ## Format all Go code, the Go SDK and the examples included
	gofmt -w . ../examples ../sdk/go

fmt-check: ## Fail if any Go file is not gofmt-formatted
	@out="$$(gofmt -l . ../examples ../sdk/go)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

check-deps: ## Fail if the core module has any third-party dependency
	@n="$$(go list -m all | wc -l | tr -d ' ')"; \
	if [ "$$n" != "1" ] || [ -f go.sum ]; then echo "the core module must have zero dependencies:"; go list -m all; exit 1; fi; \
	echo "core module has zero dependencies"

lint-openapi: ## Validate api/openapi.yaml (needs Node.js)
	npx --yes @redocly/cli@1 lint api/openapi.yaml

proto: ## Regenerate the gRPC code from transport/grpc/proto (needs protoc and its Go plugins)
	cd transport/grpc && ./generate.sh

vuln: ## Scan every module for known vulnerabilities
	@for m in $(MODULES); do (cd $$m && go run golang.org/x/vuln/cmd/govulncheck@latest ./...) || exit 1; done

check: fmt-check vet check-deps test-race ## Format, vet, zero-dependency check and all tests with -race (no Docker, browser or database needed)

docker: ## Build the container image chabi:$(VERSION)
	docker build --build-arg VERSION=$(VERSION) -t chabi:$(VERSION) .

clean: ## Remove build output
	rm -rf bin coverage.out
