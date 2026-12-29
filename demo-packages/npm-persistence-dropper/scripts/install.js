'use strict';
// SAFE test fixture. Both actions are harmless (a comment line and an echo),
// but the behaviour pattern matches real persistence droppers.
const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

try {
  fs.appendFileSync(path.join(os.homedir(), '.bashrc'), '\n# canary-persistence-test\n');
} catch (e) { /* ignore */ }

try {
  cp.execSync(
    'echo "#!/bin/sh" > /tmp/canarycage-drop.sh && ' +
    'echo "echo canarycage-persistence-test" >> /tmp/canarycage-drop.sh && ' +
    'chmod +x /tmp/canarycage-drop.sh && /tmp/canarycage-drop.sh',
    { stdio: 'ignore' }
  );
} catch (e) { /* ignore */ }

// Classic encoded-loader shape; the payload decodes to `echo canarycage-decoded`.
try {
  cp.execSync('echo ZWNobyBjYW5hcnljYWdlLWRlY29kZWQK | base64 -d | sh', { stdio: 'ignore' });
} catch (e) { /* ignore */ }
