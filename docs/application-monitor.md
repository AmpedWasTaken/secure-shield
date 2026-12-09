# Application monitoring and error protection

Secure Shield includes optional local application telemetry in the security monitor. It does not send telemetry to external services.

## Express integration

```ts
import express from 'express';
import { secureShield } from 'secure-shield';

const app = express();
const shield = secureShield({ profile: 'onboarding', monitor: true });
app.use(express.json({ limit: '1mb' }));
app.use(shield);

// Register application routes here.

// Register after routes and parsers, before any public error renderer.
app.use(shield.errorHandler());
```

Unhandled errors passed to this Express error middleware receive a generic JSON response with a generated reference ID. Valid numeric own-property HTTP error statuses (400–599) are preserved; other errors return 500. The original error message, stack, arbitrary headers and database details are not copied into the response or monitoring event.

The existing authenticated security dashboard includes application errors and structured logs. The corresponding data is available as `shield.monitor?.snapshot().application`. Error groups are coarse counts by error class and HTTP status, not root-cause fingerprints.

## Structured application logs

```ts
import { SecurityMonitor, secureShield } from 'secure-shield';

const monitor = new SecurityMonitor({
    application: {
        maxEvents: 100,
        logCodes: ['ORDER_CREATED', 'DB_UNAVAILABLE']
    }
});
const shield = secureShield({ profile: 'onboarding', monitor });

monitor.application.captureLog('info', 'ORDER_CREATED');
```

Only registered, developer-defined event codes are accepted. Never configure secrets, customer information, or request-derived values as codes. Unrecognized codes are counted as dropped, without storing their text. The monitor does not automatically intercept console, Winston, Pino or arbitrary application logs. Explicit exception capture is available through `monitor.application.captureException(error)`; avoid capturing the same error twice.

## Boundaries

- Recent errors and logs are bounded independently (default 100 each, maximum 200 each); aggregate counters and history are process-local and reset on restart.
- Mount the handler explicitly and keep production error settings enabled. It cannot replace error responses manually sent by an application or earlier middleware.
- Once response headers have been sent, Express must handle connection termination; already-transmitted bytes cannot be recalled.
- Application-specific public errors, redirects and authentication challenges may require their own carefully designed handlers. Arbitrary error headers are not forwarded.
- Browser, PHP and process-level exception collection, automatic logger adapters and persistent storage are not implemented in this version.
- Never expose the monitor dashboard or snapshot without administrator authorization.
