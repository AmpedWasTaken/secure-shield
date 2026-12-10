<p align="center">
  <img src="docs/assets/secure-shield-banner.svg" alt="Secure Shield — embedded application security for Node.js and PHP" width="100%">
</p>

<h1 align="center">Secure Shield</h1>
<p align="center">Local-first application security middleware and safe runtime adapters.</p>

<p align="center">
  <a href="https://github.com/AmpedWasTaken/secure-shield/actions/workflows/ci.yml"><img src="https://github.com/AmpedWasTaken/secure-shield/actions/workflows/ci.yml/badge.svg" alt="CI on main"></a>
  <a href="https://www.npmjs.com/package/secure-shield"><img src="https://img.shields.io/npm/v/secure-shield?label=npm" alt="Published npm version"></a>
  <img src="https://img.shields.io/badge/Node.js-22%2B-339933" alt="Node.js 22+">
  <img src="https://img.shields.io/badge/PHP-8.2%2B%20experimental-777BB4" alt="PHP 8.2+ experimental">
  <img src="https://img.shields.io/badge/license-MIT-55c9b0" alt="MIT license">
</p>

<p align="center">
  <a href="#quick-start-nodejs">Quick start</a> ·
  <a href="#native-sql-injection-and-xss-detection">Native engine</a> ·
  <a href="#php">PHP</a> ·
  <a href="#safe-database-access">Database protection</a> ·
  <a href="#security-monitor">Monitor</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#security-and-limitations">Security</a>
</p>

> **Development preview:** The native libinjection integration, PHP package, monitor and safe database adapters are experimental changes in this branch. They are not yet part of a validated npm or Packagist release. Use the source checkout for these examples, not an older published package.

## Why Secure Shield?

Secure Shield adds a local inspection layer between untrusted HTTP requests and your application handlers. It can monitor suspicious input or reject a request before the controller receives it. An optional native engine uses [libinjection](https://github.com/libinjection/libinjection) for parser-based SQL injection and XSS detection.

The goal is defense in depth without an external scanning service, cloud API, or AI dependency. Request detection complements, but never replaces, safe application code.

## Features

| Feature | Node.js | PHP preview |
| --- | --- | --- |
| SQL injection and XSS detection | Heuristics; optional native engine | Native engine |
| NoSQL injection and additional payload heuristics | Yes | Not yet |
| Unsafe object key detection | Yes | Array key inspection |
| Bounded parsed-input inspection | Yes | Yes |
| Monitor / block mode | Built-in middleware | Caller-controlled |
| HTTP request validation | Yes | Use framework / ingress |
| Security headers | Yes | Use framework / ingress |
| Process-local rate limiting | Yes | Not yet |
| Explicit parameter-bound SQL adapter | Experimental | Experimental PDO adapter |
| HTML sanitization utilities | Yes | Use framework sanitizer |
| Redacted threat events | Yes | Category returned to caller |
| Admin dashboard and JSON statistics | Experimental | Not yet |
| Throttled owner notification hook | Experimental | Not yet |
| External detection service required | No | No |

## How it works

```mermaid
flowchart TD
    A[Incoming HTTP request] --> B[Ingress and bounded body parsing]
    B --> C[Secure Shield request inspection]
    C --> D{Policy decision}
    D -->|Reject| E[HTTP error response]
    D -->|Allow or monitor| F[Application handler]
    F --> G[Registered parameter-bound database statements]
```

1. The ingress and framework parse the request with explicit byte limits.
2. Node middleware applies configured headers, rate limiting and HTTP validation.
3. Secure Shield walks parsed request fields and keys within bounded depth, size and node limits.
4. Detection uses the configured engine. Block mode stops detected threats; monitor mode reports them without blocking. Hard validation errors remain enforced.
5. The application uses safe database APIs and context-appropriate output encoding regardless of the detection result.

PHP currently exposes an explicit inspection method rather than automatic framework middleware.

## Quick start: Node.js

**Requirements:** Node.js 22 or newer and Express. For released functionality:

```bash
npm install secure-shield
```

For the experimental functionality in this branch, clone the source checkout, run `npm ci` and `npm run build`, then install the built local package in your application.

```ts
import express from 'express';
import { SecureShield } from 'secure-shield';

const app = express();
const shield = new SecureShield({
  mode: 'monitor',
  onThreat: event => console.info(event)
});

app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use(shield.middleware());

app.get('/health', (_req, res) => res.json({ ok: true }));

app.listen(3000);
```

Start in monitor mode and review events against normal application traffic before switching to `mode: 'block'`. Register middleware after the relevant parser and before business logic. Route parameters are only available once a route is matched; inspect them with route-level middleware as appropriate.

Call `shield.close()` on shutdown. Do not log request payloads or credentials.

### Managed middleware and rollout profiles

```ts
import { secureShield } from 'secure-shield';

const protection = secureShield({ profile: 'onboarding' });
app.use(protection);
// protection.diagnostics() returns a redacted local snapshot.
// protection.close() releases resources during shutdown.
```

The onboarding profile selects monitor mode and CSP report-only when headers are not explicitly configured, and preserves security headers already present on the response. Existing enforcing CSP remains untouched. Report-only does not imply CSP reports are collected. The enforce profile selects blocking mode and retains its existing header behavior; applications can explicitly opt into `securityHeaders: { preserveExisting: true }`. Static header values are compiled and validated at initialization. Diagnostics describe configured behavior, not the final headers emitted by the application or its reverse proxy. Hard request validation and rate limits remain active during onboarding. Asynchronous observer rejections are isolated and counted. Review the [enterprise roadmap](docs/enterprise-roadmap.md) and [upstream research catalog](docs/research-catalog.md) for future plans.

### Read-only request assessment

The middleware and `assessRequest(req)` share the same parsed-input inspection pipeline. Assessment returns an allow/block decision, a status for rejections and redacted events. It does not apply rate limits or headers, update counters, or call observers. Use it for controlled integration testing; it is not a substitute for installing the middleware and must not be exposed as an unauthenticated endpoint. The older `checkRequest()` method checks only structural validity and inspection limits.

Monitor-mode events are deduplicated by detection category and input source within each request. Events remain separate across requests. This reduces repeated reports without disabling field inspection. Detector errors propagate rather than being reported as safe input.


### CSS asset protection (experimental, Node.js)

Use the explicit `inspectCssAsset` API to inspect complete local CSS files before publishing or serving them. It can flag unusual stylesheet structure for manual review (including possible CSSHide-style concealment) and enforce trusted build-time SHA-256 integrity. Heuristics are not malware confirmation and do not block by themselves. A clean heuristic result does not guarantee safety.

```ts
import { inspectCssAsset } from 'secure-shield';

// Pass the exact uncompressed asset bytes and a trusted reviewed build digest.
const result = inspectCssAsset(cssBuffer, { expectedSha256: trustedManifestDigest });
// Your asset handler or deployment gate must reject result.decision === 'block'.
// Send review decisions to your security monitoring workflow.
```

Without a trusted digest, the API reports suspicious assets or inspection limits as `review`. With a trusted digest it rejects mismatches and oversized inputs. Do not generate the trusted manifest from an unreviewed deployment or accept digests from clients. The default limit is 256 KiB; configure it for larger assets up to 4 MiB. Assessment returns only a decision, reason and byte count. It does not retrieve remote resources, decode hidden content or execute CSS. This API is not automatically applied to Express static assets, uploaded files, CDN responses, or PHP applications. For browser assets, use Subresource Integrity where applicable as an additional control.

## Native SQL injection and XSS detection

The experimental engine integrates the original C implementation of libinjection using a small shared ABI. Node.js loads a Node-API addon and PHP uses a local shared library.

### Build on Linux

You need a C compiler, matching Node headers and a reviewed, integrity-verified libinjection 4.x source checkout.

```bash
bash native/build-linux.sh /absolute/path/to/libinjection \
  /absolute/path/to/node/include/node /absolute/path/to/output
```

Outputs:

- `shield-injection.node` — Node.js addon.
- `libshield-injection.so` — PHP FFI library.
- Upstream license file.

Install binaries in an administrator-owned deployment directory. Never load a native library path from a request.

```ts
import { SecureShield, loadLibinjection } from 'secure-shield';

const shield = new SecureShield({
  mode: 'monitor',
  injectionEngine: loadLibinjection('/opt/secure-shield/shield-injection.node')
});
```

The optional engine replaces the SQLi and XSS checks inside the middleware. The legacy generic payload detector remains a separate heuristic layer; disabling it also removes its other checks. Review overlap during tuning rather than silently disabling protections. Engine failures must reach an error handler that terminates the request with a generic 5xx.

See the [native integration guide](docs/native-injection.md) for deployment details.

## PHP

**Requirements:** PHP 8.2+, FFI enabled under a reviewed deployment policy, and the Linux native library. PDO is also required by the development Composer package. Shared hosting may not support FFI.

The Composer package is not yet published on Packagist. Use a local Composer path repository pointing at `packages/php` from the source checkout, or load the class directly for development.

```php
<?php
require '/path/to/secure-shield/packages/php/src/Shield.php';

use SecureShield\Shield;

try {
    $shield = new Shield('/opt/secure-shield/libshield-injection.so');
    $finding = $shield->inspect([
        'query' => $_GET,
        'form' => $_POST,
    ]);
    if ($finding !== null) {
        http_response_code($finding === 'INSPECTION_LIMIT_EXCEEDED' ? 413 : 403);
        exit;
    }
} catch (Throwable $error) {
    http_response_code(500);
    exit;
}

// Continue to your application handler.
```

Supply the same bounded parsed JSON, route parameters and other inputs consumed by your application. This example only handles query and form fields. Do not enable FFI globally just to install Secure Shield.

## Safe database access

Request filtering cannot determine whether every possible application query is safe. The experimental database adapters help keep trusted SQL text separate from untrusted values. Register static SQL at startup and execute it by name.

### Node.js — mysql2

```ts
import { SafeDatabase } from 'secure-shield';

// pool is a mysql2 promise-based connection pool.
const db = new SafeDatabase({
  findCustomer: {
    sql: 'SELECT name FROM customers WHERE id = ?',
    parameterCount: 1
  }
}, (sql, values) => pool.execute(sql, values));

const result = await db.execute('findCustomer', [customerId]);
```

For PostgreSQL, register SQL using the driver's positional placeholder syntax and pass values separately to the driver's parameter-binding API.

### PHP — PDO

```php
use SecureShield\SafeDatabase;

// $pdo is configured with exception mode and native prepares where supported.
$db = new SafeDatabase($pdo, [
    'findCustomer' => [
        'sql' => 'SELECT name FROM customers WHERE id = ?',
        'parameterCount' => 1,
    ],
]);

$customer = $db->execute('findCustomer', [$customerId])->fetch();
```

These adapters do not intercept arbitrary SQL driver calls. Only register developer-owned SQL and authorize each operation independently. Never derive SQL text or permitted statement names from untrusted requests.

## Security monitor

Secure Shield Monitor adds optional process-local security telemetry, an administrator dashboard and a notification hook. See the [monitor guide](docs/monitor.md).

```ts
import { SecurityMonitor, SecureShield } from 'secure-shield';

const monitor = new SecurityMonitor({
  maxEvents: 100,
  alertThreshold: 10,
  cooldownMs: 300_000,
  notify: async alert => {
    // Your own configured email or messaging transport.
    await sendOwnerAlert(alert);
  }
});

const shield = new SecureShield({ mode: 'monitor', monitor });
app.use(shield.middleware());

// Supply your existing administrator authorization check.
app.get('/admin/security', monitor.dashboard(isAuthorizedAdmin));
app.get('/admin/security/data', monitor.dashboard(isAuthorizedAdmin, 'json'));
```

The dashboard shows allowed and blocked middleware decisions, error counts, findings by category, a 60-minute trend, recent redacted events and delivery status. Findings are not confirmed attacks. Monitor data is in memory, resets on restart and is not shared across workers. No notification is sent unless you configure a transport. PHP monitoring and persistent storage are not yet supported.

## Configuration

```ts
const shield = new SecureShield({
  mode: 'monitor',
  sqlProtection: true,
  xssProtection: true,
  noSqlProtection: true,
  payloadProtection: true,
  rateLimit: {
    maxRequests: 100,
    windowMs: 60_000,
    maxClients: 10_000
  },
  inspection: {
    maxDepth: 16,
    maxNodes: 2048,
    maxBytes: 65_536,
    maxFieldBytes: 8192
  },
  onThreat: event => console.info(event)
});
```

| Option | Purpose |
| --- | --- |
| `profile` | Optional onboarding or enforce rollout profile |
| `enabled` | Enable or disable middleware |
| `mode` | `monitor` or `block`; defaults to blocking |
| `sqlProtection`, `xssProtection` | Enable respective detectors |
| `injectionEngine` | Optional native or custom parser engine |
| `noSqlProtection`, `payloadProtection` | Enable additional Node heuristics |
| `inspection` | Bound parsed input depth, nodes and bytes |
| `rateLimit` | Configure or disable process-local rate limiting |
| `securityHeaders` | Configure or disable security headers |
| `requestValidation` | Allowed methods, hosts, content types and declared body length |
| `logging` | Optional logging; disabled by default |
| `onThreat` | Receive category, action and source without raw payload |
| `monitor` | Optional local SecurityMonitor instance |

### Request outcomes

| Status | Meaning |
| --- | --- |
| 400 | Invalid request or unsafe object key |
| 403 | Detected threat in block mode |
| 405 | Disallowed HTTP method |
| 413 | Body or parsed inspection limit exceeded |
| 415 | Unsupported content type |
| 429 | Rate limit exceeded |
| 5xx | Unexpected engine or application error; configure a terminating error handler |

## Development

Try the included local Express example without a separate database, package installation or test application:

```bash
npm ci
npm run build
npm run example
```

Open `http://127.0.0.1:3000/health`. The example binds to loopback and imports the current local build. It is not a production deployment template.

### Validation

```bash
npm ci
npm run build
npm test
npm run test:smoke
npm run lint
npm pack --dry-run
```

Native integration tests require the separate native build and PHP CLI with FFI and PDO SQLite. See [CI workflows](.github/workflows) and the [native guide](docs/native-injection.md).

## Roadmap

- Persistent monitor storage, multi-instance aggregation and PHP monitoring.
- Native binary packaging and cross-platform builds.
- Contextual field policies and measurable false-positive reduction.
- Symfony, Laravel and additional Node framework integrations.
- Additional safe runtime adapters and optional rulesets.
- Shared conformance tests, benchmarks and independent security review.

## Security and limitations

Secure Shield is not a guarantee against SQL injection, XSS or other attacks. False positives and false negatives are possible. Always use parameterized SQL, context-specific output encoding, maintained HTML sanitizers, authentication, authorization and safe framework configuration.

- Configure trusted reverse proxies explicitly; never blindly trust forwarding headers.
- Enforce actual wire-body and decompression limits before parsing.
- Request inspection cannot protect against every stored or DOM-based XSS scenario.
- Rate limits are process-local, not distributed.
- Native loading is experimental and Linux-only; PHP feature parity and automatic runtime interception are not yet provided.
- The development branch has not completed release validation or an independent security audit.
- Encryption helpers require a stable 32-byte key. Previously generated random keys cannot be reconstructed after restart. Decryption returns UTF-8 text.
- Test stricter security headers and CSP against your application before deployment.

Read the [security policy](SECURITY.md). Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/AmpedWasTaken/secure-shield/security/advisories/new).

## License

MIT. libinjection is a separate upstream project; retain its applicable license notices when distributing native builds.

<p align="center">Built by <a href="https://github.com/AmpedWasTaken">Amped</a> · Local-first security for developers.</p>
