# Database Design

## Overview
PostgreSQL serves as the single source of truth for Marten.

## Design Principles
- Relational integrity with foreign key constraints and indexes.
- Database migrations managed via `golang-migrate`.
- Type-safe query generation using `sqlc`.
- Environment-based connection configuration with connection pooling.
