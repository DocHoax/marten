#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TS_ARTIFACT="tests/ts_interop_output.json"
GO_ARTIFACT="tests/go_interop_output.json"

# Ensure cleanup on exit (success or failure)
cleanup() {
    echo "=== Cleanup: Removing temporary exchange artifacts ==="
    rm -f "$TS_ARTIFACT" "$GO_ARTIFACT"
}
trap cleanup EXIT

echo "=== Step 1: TypeScript producer ==="
cd frontend
npx tsx src/interop-gen.ts
cd "$REPO_ROOT"

echo "=== Step 2: Go consumer (integration test package) ==="
cd backend
go test -count=1 -race -tags interop ./internal/identity/interop/...
cd "$REPO_ROOT"

echo "=== Step 3: Go producer ==="
cd backend
go run cmd/interop-gen/main.go -out ../$GO_ARTIFACT
cd "$REPO_ROOT"

echo "=== Step 4: TypeScript consumer (dedicated interop test) ==="
cd frontend
npx vitest run src/__tests__/interop.test.ts
cd "$REPO_ROOT"

echo "=== Bidirectional Signature Exchange Orchestration Completed Successfully ==="
