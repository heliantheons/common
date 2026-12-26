# Common

Shared Go packages used by the Helios services. This repository is for code that is independent of a product domain: configuration, database and Redis clients, logging, pagination, patch handling, mail, throttling, and small infrastructure helpers.

The platform-facing packages are intentionally small:

- `log`: independent `log/slog` JSON loggers with trace/span correlation.
- `metric`: independent Prometheus registries and safe custom metric helpers.
- `crypto`: deprecated compatibility API for existing consumers; new code imports the specific modules below.
- `crypto/symmetric`, `crypto/asymmetric`, `crypto/kdf`, and `crypto/password`: independently versioned [cryptography modules](docs/crypto-modules.md).
- `eventing`: config-driven CloudEvents v1.0 HTTP publisher (`[eventing] endpoint / source / timeout`), event delivery request signing/verification middlewares (`X-Event-*`), and event-context-bound `SealPayload`/`OpenPayload` helpers.
- `errs`: transport-independent error model (`Kind`, `Message`, `Cause`) with HTTP/Gin and gRPC boundary adapters.
- `accessctl`: [request limits and failure counters](docs/access-control.md). Storage errors stop the operation and must be handled by the caller.
- `nacos`: independently versioned module (`github.com/heliantheons/common/nacos`) wrapping the official `nacos-sdk-go/v2` for pulling and live-watching cluster r-nacos / Nacos 2.x configurations.

Applications write logs to stdout and expose Prometheus metrics. They do not
configure an OTLP endpoint; Alloy/Beyla owns collection and trace export.

Authentication-specific code belongs in [`aegis-go`](https://github.com/heliantheons/aegis-go). Hermes gRPC contracts live in [`hermes`](https://github.com/heliantheons/hermes) under `proto/v1`.

## Mail transport

The SMTP pool verifies the configured server hostname for STARTTLS and implicit
TLS, with TLS 1.2 as the minimum version. Certificate verification remains
enabled; SMTP startup verification and actual pooled delivery use the same
server identity.

## Install

```bash
go get github.com/heliantheons/common/pagination
```

Import the package you need directly:

```go
import "github.com/heliantheons/common/pagination"
```

## Development

```bash
make test
make lint
make tidy
```

These commands cover the root module and all four cryptography modules with workspace overrides disabled.

The API query conventions implemented by `filter`, `pagination`, and `patch` are documented in [`docs/api-query-design.md`](docs/api-query-design.md).

The logging, metrics, and tracing contracts are documented in [`docs/observability.md`](docs/observability.md).

The unified error handling and HTTP/gRPC boundary conventions implemented by `errs` are documented in [`docs/error-handling.md`](docs/error-handling.md).

## Package policy

- Packages must not depend on a Helios service or a product domain.
- Prefer a small package with an explicit API over a general-purpose utility bucket.
- Breaking changes require all known consumers to be migrated first.
