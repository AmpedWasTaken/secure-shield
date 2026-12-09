# SecureShield

Security middleware for Node.js and Express applications. Local request inspection, security headers, request validation and rate limiting.

> Defense in depth, not a substitute for parameterized database queries, output encoding, authentication or authorization.

## Installation

```sh
npm install secure-shield
```

## Express — quick start

```ts
import { secureShield } from 'secure-shield';

// Register after your existing bounded body parser, before application handlers.
const protection = secureShield({ profile: 'onboarding' });
app.use(protection);
// Call protection.close() as part of your application's graceful shutdown.
```

The functional API uses the same engine as the class below. Choose an explicit rollout profile:

| Profile | Heuristic detections | Default CSP | Structural checks and rate limits |
| --- | --- | --- | --- |
| `onboarding` | Observe | Report-only | Enforced |
| `enforce` | Block | Enforced | Enforced |
| Omitted (legacy) | Block unless `mode` is set | Enforced | Enforced |

Explicit header settings replace the onboarding header preset. Other security headers can still affect an application. Existing upstream or application CSP policies remain in force. Onboarding is not a passive-only mode; review rate limits, allowed content types, body parsing and headers before deployment. An explicitly conflicting `mode` and `profile` is rejected. No dashboard or cloud service is required.

### Local diagnostics

```ts
const status = protection.diagnostics();
console.info(status.profile, status.controls, status.csp, status.counters);
```

The snapshot has a versioned schema and contains configuration summaries and aggregate counters, not request payloads, client IDs or credentials. `inspected` counts requests entering enabled middleware; `passed` means forwarded to the next handler, not a successful application response. `blocked` counts policy decisions and `observedMatches` counts monitor-mode detector matches (multiple matches per request are possible). `errors` and `observerErrors` count internal and observer failures respectively. Counters are process-local, reset on restart and do not establish attack impact. The detector label describes configured implementation, not detector accuracy or runtime health. Expose diagnostics only to authorized operators; the package does not create an HTTP diagnostics endpoint.

## Express — full configuration

```ts
import express from 'express';
import { SecureShield } from 'secure-shield';

const app = express();
const shield = new SecureShield({ mode: 'monitor' });

app.use(express.json({ limit: '64kb' }));
app.use(shield.middleware());
```

Start in monitor mode, review false positives, then use block mode when the policy fits your application. Set trusted proxies explicitly using Express configuration; do not blindly trust forwarding headers. Use a parser or ingress with actual byte limits (including chunked and compressed requests); inspection limits apply to parsed fields, not wire bytes. For route parameters, mount the middleware after the route has been matched.

```ts
const shield = new SecureShield({
    mode: 'block',
    rateLimit: { maxRequests: 100, windowMs: 60000, maxClients: 10000 },
    inspection: { maxDepth: 16, maxNodes: 2048, maxBytes: 65536 },
    onThreat: event => console.info(event)
});
```

Call `shield.close()` when shutting down. Rate limits are process-local. Logging is off unless explicitly enabled. Observer events contain only category, action and source. Rate-limit, request-validation and inspection-budget blocks also emit events. Callbacks may be asynchronous; callback failures do not change request decisions. Keep callbacks bounded and non-blocking. An explicit stable 32-byte key is required for encryption. Store keys securely and do not use the generic sanitizer as a replacement for context-specific escaping or SQL parameters.

## Project roadmap

Secure Shield aims to remain free, public and self-hostable, with a single framework-level integration and optional advanced configuration. See the [developer-first roadmap](docs/enterprise-roadmap.md) and [upstream research catalog](docs/research-catalog.md). These are plans, not shipped capabilities.

## Status

This package uses heuristic detectors; false positives and false negatives are possible. Distributed rate limiting, edge adapters, an independent security audit and performance benchmarks are not yet provided. See [SECURITY.md](SECURITY.md).

MIT license.

## Migration notes for the development branch

- Node.js 22 or newer is required. The rate limiter is now a bounded, fixed-window, process-local limiter. Legacy brute-force options do not implement a separate authentication policy; use a login-specific control until that module is available.
- Encryption requires a stable key; decryption returns UTF-8 text, including serialized JSON. Previously generated random keys cannot be reconstructed after process restart. Do not upgrade encrypted-data workflows without checking existing key availability.
- Security headers are stricter, so test CSP against your frontend. The legacy generic payload detector overlaps other heuristic modules; disable it separately if you need to suppress those checks.
- This branch has not completed release validation and should not be treated as a supported release.

## Experimental native detection

The optional libinjection integration for Node.js and PHP is documented in [Native injection detection](docs/native-injection.md). It requires a separate Linux native build and has not been released for production.
