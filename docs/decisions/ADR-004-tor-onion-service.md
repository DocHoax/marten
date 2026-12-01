# Architecture Decision Record: Tor v3 Onion Service Deployment Strategy

## Status
Accepted

## Context
Marten prioritizes user privacy and network metadata protection against traffic analysis and surveillance.

## Decision
Deploy Marten as a Tor v3 Onion Service (`.onion`), hiding server IP addresses and encrypting end-to-end transport within the Tor network.

## Consequences
- Enhanced privacy and metadata protection for all users.
- Inherent resistance to DDoS and IP exposure.
- Requires Tor Browser or Tor proxy configuration for clients.
