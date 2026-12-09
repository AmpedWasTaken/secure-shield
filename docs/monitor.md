# Secure Shield Monitor

[Back to README](../README.md)

An optional local monitor for the Node.js middleware. It tracks middleware decisions and detector findings, presents a read-only administrator dashboard and provides a throttled notification callback.

**Experimental development feature.** No public route, outbound connection, external account, database or mail provider is created automatically. The PHP package does not yet include monitor integration.

## Enable monitoring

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

The snapshot includes lifetime middleware decision counts (allowed, blocked, errors), detector category totals, 60 one-minute buckets, recent findings and delivery counters. A decision is not the eventual HTTP response: allowed means the request was passed onward by Secure Shield. Findings are not confirmed attacks, and a request may contain multiple findings in monitor mode. Rate limits and validation errors count as blocked decisions, not necessarily injection findings.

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

## Storage and privacy

No raw payloads, query values, full paths, headers, IP addresses, cookies, tokens or passwords are retained by the monitor. Events include timestamp, category, action and source only. The monitor retains at most 200 recent findings and 60 minute buckets. Counters and history live in memory and reset on process restart; separate worker processes have separate data and cooldowns. There is no durable storage, multi-instance aggregation, real-time streaming, built-in email transport, PHP dashboard or external management service yet.

Do not expose security telemetry to ordinary website users. Apply your existing administrator authentication, auditing and access policies. Notification messages represent signals, not proof of compromise.
