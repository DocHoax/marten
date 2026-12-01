# Architecture Decision Record: Centralized Modular Monolith

## Status
Accepted

## Context
Marten requires multiple business domains including identity, communities, discussions, messaging, moderation and notifications, initially built by a small engineering team.

## Decision
Use a modular monolith implemented in Go. Each business domain has clearly defined responsibilities and application interfaces.

## Consequences
- Simpler deployment and local development.
- Straightforward transactions and reduced infrastructure complexity.
- Clear architectural boundaries for future service extraction if needed.
