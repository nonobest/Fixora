BINARY := kubectl-fixora
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
SHADOW_PROBE_IMAGE ?=
LDFLAGS := -s -w -X github.com/fixora/kubectl-fixora/internal/version.Version=$(VERSION) -X github.com/fixora/kubectl-fixora/internal/shadow.releaseProbeImage=$(SHADOW_PROBE_IMAGE)

.PHONY: build test test-coverage lint install clean release e2e-kind

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/kubectl-fixora

test:
	go test ./...

test-coverage:
	go test -coverprofile=coverage.txt -covermode=atomic ./...

lint:
	golangci-lint run

e2e-kind:
	bash hack/e2e-kind.sh

install: build
	install -m 0755 bin/$(BINARY) /usr/local/bin/$(BINARY)

clean:
	rm -rf bin dist

release:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)_linux_amd64/$(BINARY) ./cmd/kubectl-fixora
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)_linux_arm64/$(BINARY) ./cmd/kubectl-fixora
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)_darwin_amd64/$(BINARY) ./cmd/kubectl-fixora
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)_darwin_arm64/$(BINARY) ./cmd/kubectl-fixora
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)_windows_amd64/$(BINARY).exe ./cmd/kubectl-fixora
