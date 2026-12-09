# Secure Shield Monitor

[Back to README](../README.md)

An optional local monitor for the Node.js middleware. It tracks middleware decisions and detector findings, presents a read-only administrator dashboard and provides a throttled notification callback.

**Experimental development feature.** No public route, outbound connection, external account, database or mail provider is created automatically. The PHP package does not yet include monitor integration.

## Enable monitoring

For the simplest setup, use the built-in monitor with default local limits:

```ts
const protection = secureShield({ profile: 'onboarding', monitor: true });
app.use(protection);
// Read protection.monitor?.snapshot() in trusted server code.
```

Import `secureShield` from the package and mount after bounded parsing. No HTTP endpoint or outbound notification transport is created automatically. For custom limits or notifications, use an explicit monitor instance:

```ts
import { SecurityMonitor, SecureShield } from 'secure-shield';

const monitor = new SecurityMonitor({
  maxEvents: 100,
  alertThreshold: 10,
  cooldownMs: 300_000
});

const shield = new SecureShield({
  mode: 'monitor',
  monitor
});

app.use(shield.middleware());
```

As usual, mount after bounded parsing and before the relevant application handlers. Review detector accuracy before changing to block mode.

## Dashboard and JSON API

Mount read-only routes behind existing administrator authentication. The authorization callback must verify the authenticated principal's administrator permission server-side; never trust a request header or query parameter to establish identity. The callback must return exactly true to allow access.

```ts
app.get('/admin/security', monitor.dashboard(isAuthorizedAdmin));
app.get('/admin/security/data', monitor.dashboard(isAuthorizedAdmin, 'json'));
```

Here, isAuthorizedAdmin is your own trusted authentication and authorization function. Do not mount these routes on an unauthenticated public interface. Responses are marked no-store. The HTML dashboard is server-rendered, with no external scripts, fonts or third-party assets. Reload it to refresh the figures.

The snapshot includes lifetime middleware decision counts (allowed, blocked, errors), detector category totals, 60 one-minute buckets, recent findings and delivery counters. A decision is not the eventual HTTP response: allowed means the request was passed onward by Secure Shield. Findings are not confirmed attacks, and a request may contain multiple findings in monitor mode. Rate limits, request validation and inspection-budget rejections are listed separately in `policyCategories` and recent security events. They count as blocked decisions, not detector findings, and do not trigger detector-finding notification thresholds. The bounded recent history is shared by both event types.

## Owner notifications

Supply a notification adapter using an existing mail or messaging service. Configure the recipient on the server, never from untrusted input.

```ts
const monitor = new SecurityMonitor({
  alertThreshold: 10,
  cooldownMs: 300_000,
  notify: async alert => {
    await sendOwnerAlert({
      subject: 'Secure Shield: elevated security activity',
      text: [
        'Detector findings this minute: ' + alert.findingsInMinute,
        'Latest category: ' + alert.latest.category,
        'Action: ' + alert.latest.action,
        'Time (UTC): ' + alert.timestamp
      ].join('\n')
    });
  }
});
```

sendOwnerAlert is an application-provided transport that uses a verified owner recipient and a bounded network timeout. Configure SMTP or a transactional email service in your application. No mail is sent unless you provide this callback.

Alerts trigger once the current minute reaches the threshold, subject to a global cooldown and one in-flight delivery per monitor. Failed sends are counted, but not automatically retried. There is no unbounded notification queue. If a callback never resolves, delivery remains suppressed until it resolves or the process restarts; implement transport timeouts.

### Example email transport (optional)

In your application, install a maintained SMTP client such as Nodemailer separately. Configure SMTP credentials, sender and the verified website-owner address using environment variables or your secret manager. For example, with an SMTP service that supports implicit TLS:

```ts
import nodemailer from 'nodemailer';

const owner = process.env.SECURITY_OWNER_EMAIL;
const sender = process.env.SECURITY_FROM_EMAIL;
const host = process.env.SMTP_HOST;
const user = process.env.SMTP_USER;
const pass = process.env.SMTP_PASSWORD;
if (!owner || !sender || !host || !user || !pass) {
  throw new Error('Missing security email configuration');
}

const transport = nodemailer.createTransport({
  host, port: 465, secure: true,
  auth: { user, pass },
  connectionTimeout: 5000,
  greetingTimeout: 5000,
  socketTimeout: 10000
});

const monitor = new SecurityMonitor({
  alertThreshold: 10,
  cooldownMs: 300_000,
  notify: async alert => {
    await transport.sendMail({
      from: sender,
      to: owner,
      subject: 'Secure Shield: elevated security activity',
      text: 'Category: ' + alert.latest.category +
        '\nFindings this minute: ' + alert.findingsInMinute +
        '\nUTC time: ' + alert.timestamp
    });
  }
});
```

The example requires application-owned SMTP configuration and is not a built-in mailer. A successful callback means the transport accepted the notification, not that the recipient received it. Avoid putting raw requests or secrets in messages.

## Middleware observer delivery

The separate middleware `onThreat` callback accepts a synchronous or asynchronous function. At most 32 callback promises are outstanding by default; configure `observerMaxPending` between 1 and 256 if needed. When capacity is exhausted, additional callback deliveries are skipped and counted in `protection.diagnostics().observer.suppressed`. Local enforcement and the local monitor are unaffected. The diagnostic snapshot also exposes the current pending count and configured capacity.

The callback receives a detached event object. Callback failures are counted in `counters.observerErrors`. There is no retry queue. Implement bounded transport timeouts; a callback that never settles occupies its slot. Synchronous callback work still runs on the request thread, so keep it small. Shut down the middleware after the HTTP server stops accepting requests; `close()` stops new callback deliveries but does not cancel already running callbacks.

## Storage and privacy

No raw payloads, query values, full paths, headers, IP addresses, cookies, tokens or passwords are retained by the monitor. Events include timestamp, category, action and source only. The monitor retains at most 200 recent findings and 60 minute buckets. Counters and history live in memory and reset on process restart; separate worker processes have separate data and cooldowns. There is no durable storage, multi-instance aggregation, real-time streaming, built-in email transport, PHP dashboard or external management service yet.

Do not expose security telemetry to ordinary website users. Apply your existing administrator authentication, auditing and access policies. Notification messages represent signals, not proof of compromise.
