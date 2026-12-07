# Fleet Console agent
#
#   make test                         unit + end-to-end tests (race detector)
#   make build                        dev binary for this machine -> bin/
#   Releasing: bump agent/VERSION and push. The vendor portal (Releases › Build
#   from GitHub) builds, signs and publishes it; consoles get it at check-in.
#   Catalog changes under ../catalog are published the same way.
#   make release bundle VERSION=1.2.3 LICENSE_PUBKEY=...   unsigned; upload to the vendor portal (Releases), which signs it
#   make catalog-unsigned             dist/catalog.json for the vendor portal to sign
#   make release sign bundle ... SIGNING_KEY=...           signing by hand, for offline setups
#   make catalog SIGNING_KEY=...      sign the App Store catalog into the panel image
#   (protocol changes: see ../protocol/Makefile)

VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LICENSE_PUBKEY ?=
PKG            := github.com/denny-bold/fleet-console/agent/internal/buildinfo
LDFLAGS        := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).LicensePubKey=$(LICENSE_PUBKEY)
GOFLAGS        := -trimpath

.PHONY: test build release sign bundle catalog catalog-unsigned devgateway vet clean

test:
	go test -race -count=1 ./...

vet:
	gofmt -l . | (! grep .) && go vet ./...

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/fleet-agent ./cmd/fleet-agent

devgateway:
	go build -o bin/devgateway ./cmd/devgateway

# Release = static Linux and Windows builds + manifest.json, then `make sign`, then `make bundle`.
# VERSION must be semver for releases: make release VERSION=1.2.3 LICENSE_PUBKEY=...
release:
	@test -n "$(LICENSE_PUBKEY)" || (echo "LICENSE_PUBKEY is required for release builds" && exit 1)
	rm -rf dist/$(VERSION) && mkdir -p dist/$(VERSION)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(VERSION)/fleet-agent-linux-amd64 ./cmd/fleet-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(VERSION)/fleet-agent-linux-arm64 ./cmd/fleet-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(VERSION)/fleet-agent-linux-armv7 ./cmd/fleet-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(VERSION)/fleet-agent-windows-amd64.exe ./cmd/fleet-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(VERSION)/fleet-agent-windows-arm64.exe ./cmd/fleet-agent
	go run ./cmd/fleet-release manifest -dir dist/$(VERSION) -version $(VERSION)

# SIGNING_KEY = raw 64-byte key from license/php/keygen.php (or FLEET_SIGNING_KEY_B64 in CI)
sign:
	go run ./cmd/fleet-release sign -dir dist/$(VERSION) $(if $(SIGNING_KEY),-key $(SIGNING_KEY))
	go run ./cmd/fleet-release verify -dir dist/$(VERSION) -pubkey $(LICENSE_PUBKEY)

# Tarball for the vendor portal's Releases page (unsigned) or, signed, for Settings › Agent releases.
bundle:
	tar -C dist -czf dist/fleet-agent-$(VERSION).tar.gz $(VERSION)
	@echo "dist/fleet-agent-$(VERSION).tar.gz"

# App Store catalog (../catalog) signed into the panel image. Without a
# SIGNING_KEY it only checks the recipes. CATALOG_VERSION sorts: newer wins.
CATALOG_VERSION ?= $(shell date -u +%Y.%m.%d.%H%M)
catalog:
	go run ./cmd/fleet-release catalog -dir ../catalog -out ../panel/resources/catalog -version $(CATALOG_VERSION) $(if $(SIGNING_KEY),-key $(SIGNING_KEY))

# Validated, unsigned catalog for the vendor portal's Releases page.
catalog-unsigned:
	go run ./cmd/fleet-release catalog -dir ../catalog -out dist -version $(CATALOG_VERSION) -unsigned

clean:
	rm -rf bin dist
