# The quality gate. `make check` runs what CI's first job runs.

VERSION := $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: check deps update fmt vet test netns-deps netns build

check: fmt vet test

# Updates every dependency to its latest version, then runs the gate.
update:
	go get -u -t ./...
	go mod tidy
	$(MAKE) check

# Lists the dependencies that have newer versions.
deps:
	go list -m -u -f '{{if .Update}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...
	GOOS=linux go vet -tags netns ./...

test:
	go test -race ./...

# The boundary, for real: root on Linux >= 5.16 with iproute2, nftables and
# util-linux. From a Mac:
#   docker run --rm --privileged -v "$PWD":/src -w /src golang:1.27 make netns-deps netns
netns-deps:
	apt-get update -qq && apt-get install -y -qq iproute2 nftables util-linux iputils-ping

netns:
	go test -tags netns -count=1 -v ./internal/netplumb/

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/hkr-connector-linux-amd64 ./cmd/hkr-connector
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/hkr-connector-linux-arm64 ./cmd/hkr-connector
