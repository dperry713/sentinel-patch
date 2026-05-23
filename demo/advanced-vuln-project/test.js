const assert = require('assert');
const app = require('./server');

console.log('Running test suite for advanced-vuln-project...');

assert.ok(app.stack || app._router, 'Express app should have routes configured.');

const routes = app._router.stack
  .filter(r => r.route)
  .map(r => r.route.path);

assert.ok(routes.includes('/api/users/profile'), 'Profile endpoint must exist.');
assert.ok(routes.includes('/api/evaluate'), 'Evaluate endpoint must exist.');
assert.ok(routes.includes('/api/download'), 'Download endpoint must exist.');

console.log('✔ All 3 tests passed successfully.');
process.exit(0);
