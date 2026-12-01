# Architecture Decision Record: REST API Design

## Status
Accepted

## Context
Marten requires a predictable, standardized API interface for client-server communication between the React frontend and Go backend.

## Decision
Use standard REST principles over HTTP with JSON payloads, structured error responses, request ID tracing, and Chi routing.

## Consequences
- Simple, standardized client consumption.
- Excellent tooling and debugging support.
- Clean separation of concerns between frontend and backend.
