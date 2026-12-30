# The quality gate. `make check` runs what CI's first job runs, in order.

TOOL      := go tool -modfile=tools/go.mod
# The tool built for this machine, to analyse the Linux-only code with.
HOSTTOOL   = $$($(TOOL) -n $(1))
PLATFORMS := linux/amd64 linux/arm64 darwin/arm64

.PHONY: crun check deps update fmt tidy vet staticcheck lint test vulncheck cross netns-deps netns-cgroup netns build reproduce release release-check release-snapshot third-party fuzz engine.test

check: crun fmt tidy vet staticcheck lint test vulncheck cross

# The bundled runtime's crun, as internal/bundled/crun/crun.lock pins it.
crun:
	@scripts/fetch-crun.sh

# The licences and sources a release carries for others' code.
third-party:
	@scripts/third-party.sh

# Updates dependencies, test ones included, and the pinned tools to their
# latest releases, then runs every check.
update:
	go get -u -t ./...
	go mod tidy
	cd tools && go get tool && go mod tidy
	$(MAKE) check

# Lists the dependencies (and pinned tools) that have newer versions.
deps:
	go list -m -u -f '{{if .Update}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all
	cd tools && go list -m -u -f '{{if .Update}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all | grep -E 'golangci-lint|honnef.co/go/tools|golang.org/x/vuln|goreleaser' || true

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	go mod tidy -diff
	cd tools && go mod tidy -diff

vet:
	go vet ./...
	GOOS=linux go vet -tags netns,dockerload ./...

staticcheck:
	$(TOOL) staticcheck ./...
	GOOS=linux $(call HOSTTOOL,staticcheck) -tags netns ./...

lint:
	$(TOOL) golangci-lint run
	GOOS=linux $(call HOSTTOOL,golangci-lint) run --build-tags netns

test:
	go test -race ./...

# Fuzzes each parser of untrusted input for FUZZTIME; `make test` runs only
# their starting cases.
FUZZTIME ?= 30s
fuzz:
	@for p in $(dir $(wildcard internal/*/fuzz_test.go)); do \
		echo "fuzz $$p"; \
		go test ./$$p -run '^$$' -fuzz . -fuzztime $(FUZZTIME) || exit 1; \
	done

vulncheck:
	GOOS=linux $(call HOSTTOOL,govulncheck) ./...

cross:
	@for p in $(PLATFORMS); do \
		echo "go build $$p"; \
		GOOS=$${p%/*} GOARCH=$${p#*/} go build -o /dev/null ./... || exit 1; \
	done

# The boundary, for real: root on Linux >= 5.16 with iproute2, nftables and
# util-linux. From a Mac:
#   docker run --rm --privileged -v "$PWD":/src -w /src golang:1.27 make netns-deps netns-cgroup netns
netns-deps:
	apt-get update -qq && apt-get install -y -qq iproute2 nftables util-linux iputils-ping curl

# In a container only: its root cgroup holds processes, so it cannot hand
# controllers down as a host's root does. This moves them to a child first.
netns-cgroup:
	mkdir -p /sys/fs/cgroup/init
	for p in $$(cat /sys/fs/cgroup/cgroup.procs); do echo $$p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true; done

netns: crun
	go test -tags netns -count=1 -v ./internal/netplumb/
	CGO_ENABLED=0 go test -tags netns -count=1 -v ./internal/bundled/

# A toolbox's whole life on a real Docker or Podman: see engine_linux_test.go.
engine.test:
	CGO_ENABLED=0 GOOS=linux go test -c -tags dockerload -o engine.test ./internal/runtime

build: crun
	CGO_ENABLED=0 go build -trimpath -o bin/hkr-connector ./cmd/hkr-connector

# Rebuilds a release's binaries from its tag, byte for byte, to check them
# against the published ones: git checkout v1.2.3 && make reproduce V=1.2.3
reproduce: crun
	@test -n "$(V)" || { echo "usage: make reproduce V=1.2.3, on the tag v1.2.3"; exit 1; }
	@for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath \
			-ldflags "-s -w -X main.Version=$(V)" \
			-o dist/reproduce/linux_$$arch/hkr-connector ./cmd/hkr-connector || exit 1; \
	done
	@cd dist/reproduce && sha256sum */hkr-connector 2>/dev/null || shasum -a 256 */hkr-connector

# Cuts a release: make release bumps the patch version of the last tag
# (0.4.0 -> 0.4.1); BUMP=minor or BUMP=major for bigger steps, or V=1.2.3.
# Renames CHANGELOG.md's "## Unreleased" to the version, commits, tags
# and pushes; CI builds a draft, to be signed.
BUMP ?= patch
LAST := $(shell git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')
NEXT := $(shell echo "$(or $(LAST),0.0.0)" | awk -F. -v b="$(BUMP)" '{ \
	if (b == "major") print $$1+1 ".0.0"; \
	else if (b == "minor") print $$1 "." $$2+1 ".0"; \
	else print $$1 "." $$2 "." $$3+1 }')
V ?= $(NEXT)

release:
	@echo "$(V)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "bad version $(V): use BUMP=major|minor|patch or V=1.2.3"; exit 1; }
	@test "$$(git branch --show-current)" = master || { echo "not on master"; exit 1; }
	@test -z "$$(git status --porcelain --untracked-files=no)" || { echo "commit or stash your changes first"; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(V)" >/dev/null || { echo "v$(V) already exists"; exit 1; }
	@grep -q '^## Unreleased$$' CHANGELOG.md || { echo "CHANGELOG.md has no '## Unreleased' section"; exit 1; }
	@echo "Releasing v$(V) (last: v$(or $(LAST),none))"
	sed -i.bak 's/^## Unreleased$$/## $(V)/' CHANGELOG.md && rm CHANGELOG.md.bak
	git commit -qm "Release v$(V)" CHANGELOG.md
	git tag "v$(V)"
	git push -q origin master "v$(V)"
	@echo "Pushed v$(V); CI builds a draft: gh run watch"
	@echo "Then sign and publish it, from chrom-ar/packages: scripts/sign-release.sh hkr-connector $(V)"

release-check:
	$(TOOL) goreleaser check

release-snapshot:
	$(TOOL) goreleaser release --snapshot --clean --skip=publish
