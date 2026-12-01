# System Architecture

## Overview
Marten is architected as a centralized modular monolith in Go with a React + TypeScript frontend, backed by PostgreSQL and accessible via Tor v3 Onion Services.

## Components
- **Backend API (`backend/`)**: Go application using Chi router, pgx, structured logging (`slog`), and modular internal packages.
- **Frontend (`frontend/`)**: React, TypeScript, Vite, Tailwind CSS, React Router, and TanStack Query.
- **Database (`backend/migrations/`)**: PostgreSQL with golang-migrate and sqlc.
- **Infrastructure (`docker-compose.yml`, `infrastructure/`)**: Docker Compose for local PostgreSQL and development services.
