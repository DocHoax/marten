# Backend Architecture

## Overview
The backend follows clean modular monolith principles with internal packages separating concerns:
- `cmd/api`: API server entrypoint.
- `cmd/migrate`: Database migration runner.
- `internal/config`: Environment-based configuration and validation.
- `internal/database`: PostgreSQL connection pool initialization via `pgx`.
- `internal/server`: Chi router setup, middleware, `/health`, and `/ready` endpoints.
- Domain packages (`identity`, `posts`, `comments`, `messaging`, `communities`, etc.): Isolated business logic modules.
