BINARY := rbacspy
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet clean install
build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/rbacspy
test:
	go test ./...
vet:
	go vet ./...
install:
	go install -ldflags "$(LDFLAGS)" ./cmd/rbacspy
clean:
	rm -f $(BINARY)
