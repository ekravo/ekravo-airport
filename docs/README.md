# Airport documentation

Ekravo Airport is a self-hostable relay that lets a website reach software on your
computer with no open port. Start with the [quick start](../QUICKSTART.md); the pages
below are the reference.

| Doc | One line | Read it when you want to |
| --- | --- | --- |
| [Quick start](../QUICKSTART.md) | Local server, first account, paired device, message round-trip | install and run Airport for the first time |
| [Architecture](architecture.md) | Components, message flow, persistence, durability, scaling | understand how the parts fit together |
| [Protocol](protocol.md) | Every WebSocket frame, acknowledgement, error code | implement or debug a client |
| [HTTP API](api.md) | Every REST endpoint: auth, devices, grants, tickets | call the HTTP API from an application |
| [Security](security.md) | Threat model, credentials, E2EE, rate limits | review what Airport does and does not protect |
| [Self-hosting](self-hosting.md) | Docker, systemd, TLS, backups, upgrades | run it in production |
| [Integration](integration.md) | Adoption path for Ekravo Desktop and Ekravo Website | add Airport to an existing product |

Every setting is documented in [`../.env.example`](../.env.example); the code that reads
it is `crates/server/src/config.rs`.

## Related

- [Contributing](../CONTRIBUTING.md): rules, setup, and the check list
- [Security policy](../SECURITY.md): how to report a vulnerability privately
- [Code of Conduct](../CODE_OF_CONDUCT.md): community standards
