VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X github.com/Karthik-099/holdfast/pkg/version.Version=$(VERSION) -X github.com/Karthik-099/holdfast/pkg/version.Commit=$(COMMIT)
TEST_DB ?= postgres://hf_app:hf_app@127.0.0.1:55432/holdfast_test
LOAD_URL ?= http://127.0.0.1:8080
LOAD_DURATION ?= 30s
LOAD_WORKERS ?= 16
export PATH := $(shell go env GOPATH)/bin:$(PATH)

.PHONY: build ui site test test-unit cover lint pr-check scan up down e2e e2e-down e2e-policy load
build: ui
	go build -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...
FIPS140 ?= v1.0.0
.PHONY: build-fips
build-fips: ui     ## FIPS 140-3 variant: Go Cryptographic Module $(FIPS140), fips140=on by default -> bin/fips/
	GOFIPS140=$(FIPS140) go build -ldflags "$(LDFLAGS)" -o bin/fips/ ./cmd/...
ui:
	cd web && npm ci && npm run build
site:            ## marketing site (Next.js static export) -> site/out
	cd site && npm ci && npm run build
test-unit:
	go test ./pkg/...
test:            ## full suite; needs a Postgres reachable at TEST_DB with a non-superuser role
	HOLDFAST_TEST_DATABASE_URL=$(TEST_DB) go test -race -count=1 ./...
cover:           ## test with coverage -> coverage.out (what CI uploads to SonarCloud)
	HOLDFAST_TEST_DATABASE_URL=$(TEST_DB) go test -race -count=1 -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1
lint:            ## same checks as the CI lint job (golangci-lint v2: vet, staticcheck, gosec, errcheck, ...)
	golangci-lint run ./...
	cd web && npx tsc -b
	cd site && npx tsc --noEmit
pr-check:        ## the fast CI checks (build, vet, gofmt, unit tests, lint, actionlint, web + site typecheck); run before a PR
	go mod tidy -diff
	@out=$$(gofmt -l $$(git ls-files '*.go')); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go build ./...
	go vet ./...
	go test -count=1 ./...
	$(MAKE) lint
	actionlint
	@echo "pr-check passed. CI also runs the race + PostgreSQL suite (make test), nested modules, Helm, image and security scans."
scan:            ## local copies of the CI security scans; needs gitleaks and trivy on PATH
	gitleaks dir . --redact --no-banner
	trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
		--helm-set existingSecret=ci,server=https://ci.example.com,enrollToken=ci,postgresql.enabled=true .
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
up:
	docker compose -f deploy/compose/docker-compose.yml up --build
down:
	docker compose -f deploy/compose/docker-compose.yml down
e2e:             ## real-cluster e2e on a fresh kind cluster (needs docker, kind, helm, kubectl, jq, openssl)
	docker build -t holdfast:e2e .
	docker build -t holdfast-operator:e2e operator
	kind delete cluster --name holdfast-e2e
	kind create cluster --name holdfast-e2e --wait 2m
	kind load docker-image holdfast:e2e holdfast-operator:e2e --name holdfast-e2e
	SERVER_IMAGE=holdfast:e2e OPERATOR_IMAGE=holdfast-operator:e2e test/e2e/run.sh
e2e-down:
	kind delete cluster --name holdfast-e2e
e2e-policy:      ## offline Kyverno policy test (needs the kyverno CLI)
	kyverno test test/e2e/kyverno
.PHONY: airgap-bundle
airgap-bundle:   ## offline install bundle -> dist/holdfast-airgap-<version>.tar.gz (flags: scripts/airgap-bundle.sh --help)
	scripts/airgap-bundle.sh
load:            ## load test a running control plane (same budgets as CI); needs HOLDFAST_LOAD_PASSWORD or HOLDFAST_LOAD_TOKEN
	mkdir -p bin && go run ./test/load -url $(LOAD_URL) -duration $(LOAD_DURATION) -workers $(LOAD_WORKERS) -p95-ms 250 -max-error-rate 0.01 -out bin/load-summary.json
