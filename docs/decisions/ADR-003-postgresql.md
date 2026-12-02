# Architecture Decision Record: PostgreSQL Database

## Status
Accepted

## Context
Marten requires a robust, relational data store for structured platform data with strong consistency and ACID guarantees.

## Decision
Use PostgreSQL as the single primary source of truth, managed via pgx and golang-migrate, with type-safe query generation via sqlc.

## Consequences
- Reliable relational data integrity.
- Type safety and performance in database interactions.
- Clear migration path for schema evolution.
