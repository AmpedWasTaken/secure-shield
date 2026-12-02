# SecureShield

Security middleware for Node.js and Express applications. Local request inspection, security headers, request validation and rate limiting.

> Defense in depth, not a substitute for parameterized database queries, output encoding, authentication or authorization.

## Installation

```sh
npm install secure-shield
```

## Express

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

Call `shield.close()` when shutting down. Rate limits are process-local. Logging is off unless explicitly enabled. Observer events contain only category, action and source. An explicit stable 32-byte key is required for encryption. Store keys securely and do not use the generic sanitizer as a replacement for context-specific escaping or SQL parameters.

## Status

This package uses heuristic detectors; false positives and false negatives are possible. Distributed rate limiting, edge adapters, an independent security audit and performance benchmarks are not yet provided. See [SECURITY.md](SECURITY.md).

MIT license.
