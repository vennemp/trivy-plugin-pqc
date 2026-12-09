BINARY := pqc
VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet clean install-plugin

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/pqc

test:
	go test -race -v ./...

vet:
	go vet ./...

install-plugin: build
	@PLUGIN_DIR="$${XDG_DATA_HOME:-$$HOME/.trivy}/plugins/pqc"; \
	mkdir -p "$$PLUGIN_DIR"; \
	cp plugin.yaml $(BINARY) "$$PLUGIN_DIR/"; \
	echo "Installed pqc plugin to $$PLUGIN_DIR"

clean:
	rm -f $(BINARY)
