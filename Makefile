
.PHONY: help dev db-up db-down db-logs \
        backend-test backend-build frontend-dev frontend-build \
        fmt clean

help:
	@echo "Marten Development Commands"
	@echo "make dev             Start development infrastructure"
	@echo "make db-up           Start PostgreSQL"
	@echo "make db-down         Stop PostgreSQL"
	@echo "make db-logs         View PostgreSQL logs"
	@echo "make backend-test    Run Go tests"
	@echo "make backend-build   Build Go API"
	@echo "make frontend-dev    Start React development server"
	@echo "make frontend-build  Build React frontend"
	@echo "make fmt             Format Go code"
	@echo "make clean           Stop development infrastructure"

dev: db-up

db-up:
	docker compose up -d postgres

db-down:
	docker compose down

db-logs:
	docker compose logs -f postgres

backend-test:
	cd backend && go test ./...

backend-build:
	cd backend && go build -o bin/marten-api ./cmd/api

frontend-dev:
	cd frontend && npm run dev

frontend-build:
	cd frontend && npm run build

fmt:
	cd backend && gofmt -w .

clean:
	docker compose down
