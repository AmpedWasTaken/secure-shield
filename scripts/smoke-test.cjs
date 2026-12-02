const assert = require('node:assert/strict');
const { XSSDetector } = require('../dist');
const detector = new XSSDetector();
const html = detector.sanitize('<b>ok</b><script>alert(1)</script>');
assert.ok(html.includes('<b>ok</b>'));
assert.ok(!html.includes('<script'));
