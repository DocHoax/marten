
# ADR-001: Modular Monolith Architecture

## Status
Accepted

## Context

Marten requires multiple business domains including identity,
communities, discussions, messaging, moderation and notifications.

The project is initially developed by a small engineering team.

## Decision

Use a modular monolith implemented in Go.

Each business domain must have clearly defined responsibilities
and application interfaces.

## Consequences

Positive:
- Simpler deployment.
- Easier local development.
- Straightforward transactions.
- Reduced infrastructure complexity.

Negative:
- Modules share a deployment lifecycle.
- Architectural boundaries require discipline.

## Future considerations

Individual modules may be extracted into independent services
only when measurable engineering requirements justify doing so.
