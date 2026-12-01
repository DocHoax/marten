
# Marten

**Privacy-first communities. Cryptographic identities. Tor-native access.**

Marten is an open-source, privacy-focused discussion platform
designed around pseudonymous identities and community-driven
conversations.

Users can participate in discussions, create communities,
exchange encrypted messages, and manage their identities
without conventional email-based registration.

## Project Status

🚧 Under active development.

Marten is currently in its initial engineering foundation phase.
It is not yet production-ready.

## Core Features

- Cryptographic pseudonymous identities
- Community creation and membership
- Threaded discussions and comments
- Community moderation
- Private end-to-end encrypted messaging
- Real-time notifications
- Privacy-focused data management
- Tor v3 Onion Service access

## Technology Stack

### Backend
- Go
- Chi
- PostgreSQL
- pgx
- sqlc

### Frontend
- React
- TypeScript
- Vite
- Tailwind CSS

### Infrastructure
- Debian
- Docker
- Nginx
- Tor

## Architecture

Marten uses a centralized modular monolith architecture.

The application is designed to be accessed through Tor v3
Onion Services.

See `docs/` for architecture decisions, security requirements,
database design and implementation documentation.

## Development

Development instructions will be maintained in the
project documentation as the initial infrastructure is completed.

## Security

Security is a core project requirement.

Do not submit private keys, credentials, real user data,
or sensitive deployment information through GitHub issues.

Security vulnerabilities should be reported privately
through the repository's security reporting mechanism.

## Contributing

Contributions will be welcomed as the project reaches
its public development stage.

## License

Apache License 2.0.

