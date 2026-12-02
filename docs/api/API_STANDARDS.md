# API Standards

## Overview
Marten APIs adhere to RESTful principles over HTTP returning JSON responses.

## Conventions
- **Endpoints**: Lowercase kebab-case or REST resource plural nouns.
- **Responses**: Standard JSON format with appropriate HTTP status codes (200 OK, 201 Created, 400 Bad Request, 401 Unauthorized, 404 Not Found, 500 Internal Server Error).
- **Health & Readiness**: `/health` for liveness, `/ready` for database connectivity check.
- **Tracing**: Request ID middleware added to all requests for log correlation.
