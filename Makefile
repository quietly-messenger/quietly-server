# 

# Load environment variables from .env if it exists
ifneq (,$(wildcard ./.env))
	include .env
	export
endif

BINARY_NAME := quietly-server
BUILD_DIR := ./out
CMD_PATH := ./cmd/server

# Self-signed certificate for local client development (make dev-cert).
DEV_CERT_DIR := deploy/dev-certs
DEV_CERT := $(DEV_CERT_DIR)/dev-cert.pem
DEV_KEY := $(DEV_CERT_DIR)/dev-key.pem

.PHONY: build run dev-server dev-cert test migrate-up migrate-down lint

## build: compile the server binary to ./out
build:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY_NAME) $(CMD_PATH)

## run: run the server locally
run:
	go run $(CMD_PATH)

## dev-server: throwaway server for client development (see scripts/dev-server.sh)
dev-server:
	./scripts/dev-server.sh

## dev-cert: generate a self-signed dev TLS cert (idempotent; SANs localhost/127.0.0.1/10.0.2.2)
dev-cert:
	@mkdir -p $(DEV_CERT_DIR)
	@if [ -f $(DEV_CERT) ] && [ -f $(DEV_KEY) ]; then \
		echo "$(DEV_CERT) already exists — leaving it untouched (delete it to regenerate)"; \
	else \
		openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 730 \
			-keyout $(DEV_KEY) -out $(DEV_CERT) \
			-subj "/CN=quietly-dev" \
			-addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.2.2" \
			-addext "keyUsage=critical,digitalSignature,keyEncipherment" \
			-addext "extendedKeyUsage=serverAuth" 2>/dev/null \
			|| { rm -f $(DEV_KEY) $(DEV_CERT); echo "openssl failed to generate $(DEV_CERT) (is openssl installed?)" >&2; exit 1; }; \
		echo "wrote $(DEV_CERT) and $(DEV_KEY) (valid 2 years; SAN: localhost, 127.0.0.1, 10.0.2.2)"; \
	fi
	@echo "TLS_CERT_FILE=$(DEV_CERT) TLS_KEY_FILE=$(DEV_KEY) make run"

## test: run the test suite
test:
	go test -v -race ./...

## migrate-up: apply pending migrations
migrate-up:
	migrate -path migrations -database "$(DATABASE_URL)" up

## migrate-down: roll back the last migration
migrate-down:
	migrate -path migrations -database "$(DATABASE_URL)" down 1

## lint: run golangci-lint
lint:
	golangci-lint run ./...
