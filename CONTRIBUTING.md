# Contributing to Secure Shield

Open an issue or pull request for documentation, bug fixes or proposed features. Keep changes focused, preserve backward compatibility where practical, and include regression tests for security behavior.

## Local development

Use Node.js 22 or newer and run:

```sh
npm ci
npm run build
npm test
npm run test:smoke
npm run lint
npm pack --dry-run
```

For native and PHP integration tests, follow [the native guide](docs/native-injection.md). Use local fixtures and systems you are authorized to test. Do not commit credentials, private request data, generated artifacts or dependency directories.

## Security reports

Report suspected vulnerabilities privately using [the security policy](SECURITY.md). Be respectful and constructive when discussing changes.
