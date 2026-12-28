export CGO_ENABLED = 0

PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: build check dist

build:
	go build -trimpath -ldflags="-s -w" -o blackbox-ci ./cmd/blackbox-ci

check:
	go vet ./...
	go test ./...

# Binaries for all platforms in dist/
dist:
	$(foreach p,$(PLATFORMS),GOOS=$(word 1,$(subst /, ,$p)) GOARCH=$(word 2,$(subst /, ,$p)) \
		go build -trimpath -ldflags="-s -w" -o dist/blackbox-ci-$(subst /,-,$p)$(if $(findstring windows,$p),.exe) ./cmd/blackbox-ci &&) true
