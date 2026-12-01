# Security Requirements

## Overview
Security is paramount in Marten due to its focus on privacy and pseudonymous discussion.

## Core Requirements
- Never transmit private cryptographic keys to the backend.
- Use parameterized queries to prevent SQL injection.
- Enforce strict environment-based secrets management without hardcoded credentials.
- Ensure all public transport is encrypted and routed through Tor v3 onion services in production.
- Minimize data logging and storage.
