# Native SQLi/XSS detection (experimental)

The Node and PHP adapters use the same libinjection 4.x C source. The first implementation deliberately uses a small C ABI rather than adding a second parser or a Rust build layer. This is optional, local request inspection, not complete WAF/RASP coverage.

## Linux build

Obtain a reviewed libinjection 4.x source release from https://github.com/libinjection/libinjection and verify its integrity before use. Build with the matching Node headers:

```sh
bash native/build-linux.sh /absolute/path/to/libinjection /absolute/path/to/node/include/node /absolute/path/to/output
```

The build produces a Node-API addon and a PHP-loadable shared library. Preserve the upstream license. Keep these files in an administrator-owned, non-writable deployment directory. Never load a path from a request. No download or native compilation runs during npm installation.

## Node.js

```ts
import { SecureShield, loadLibinjection } from 'secure-shield';
const shield = new SecureShield({
  mode: 'monitor',
  injectionEngine: loadLibinjection('/opt/secure-shield/shield-injection.node'),
  payloadProtection: false
});
// Mount after bounded body parsing and route matching, before handlers.
app.use(shield.middleware());
```

The configured engine replaces the SQLi and XSS heuristics in middleware only. The older generic payload detector overlaps these categories, so disabling it during tuning is recommended; it also removes its other heuristic checks. Existing direct detector APIs and checkRequest() are unchanged. Engine exceptions flow to the Express error handler; configure it to return a generic 5xx and never proceed to application logic. Start with monitoring before enabling blocking.

## PHP

PHP 8.2+ and enabled FFI are required. On shared hosting, FFI may be unavailable; do not enable it globally merely to install this package. The package is not yet published on Packagist. Install locally as a Composer path package or load its class directly. Configure trusted native loading according to your deployment policy.

```php
$shield = new SecureShield\Shield('/opt/secure-shield/libshield-injection.so');
// Use the same parsed fields that your controller will consume.
$category = $shield->inspect(['query' => $_GET, 'form' => $_POST]);
if ($category !== null) {
    http_response_code($category === 'INSPECTION_LIMIT_EXCEEDED' ? 413 : 403);
    exit;
}
```

Also supply bounded parsed JSON, route parameters and any other fields consumed by your application. Do not ignore exceptions or continue on engine errors. Configure a generic 5xx error response. PHP currently offers an explicit inspection method, not automatic framework middleware.

## Limits

Parsed strings and keys are bounded; wire body size, decompression, duplicate parameters, unsupported content types and parser behavior must be handled at ingress. There are false positives and negatives. SQL prepared statements, output encoding, HTML sanitization, authorization and safe sink APIs remain mandatory. No production parity, runtime interception, Windows builds, automatic binary installation, or independent audit is claimed.
