BINARY  := aws-auth
PREFIX  ?= /usr/local
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test cover lint fmt verify install snapshot clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/aws-auth

test:
	go test -race -coverprofile=coverage.out ./...

cover: test
	go tool cover -func=coverage.out | tail -1

fmt:
	gofmt -w .

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run make fmt" && exit 1)
	go vet ./...
	golangci-lint run

verify: lint cover build

install: build
	install -d $(PREFIX)/bin
	install -m 0755 bin/$(BINARY) $(PREFIX)/bin/$(BINARY)

snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -f bin/$(BINARY) coverage.out
