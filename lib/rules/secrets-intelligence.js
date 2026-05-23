const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const crypto = require('crypto');

function generateFindingId(prefix, file, line, ruleId) {
  const hash = crypto.createHash('md5').update(`${file}:${line}:${ruleId}`).digest('hex');
  return `${prefix}-${hash.substring(0, 8)}`;
}

const SECRET_RULES = [
  {
    id: 'aws-access-key',
    name: 'AWS Access Key ID',
    regex: /\b(AKIA|ASCA|ASIA)[0-9A-Z]{16}\b/g,
    severity: 'critical',
    message: 'AWS Access Key ID leaked. Exposed cloud access keys pose a significant security risk.'
  },
  {
    id: 'stripe-secret-key',
    name: 'Stripe Secret Key',
    regex: /\b(sk_live|sk_test|rk_live|rk_test)_[0-9a-zA-Z]{24}\b/g,
    severity: 'critical',
    message: 'Stripe Secret Key leaked. Financial credentials should not be hardcoded.'
  },
  {
    id: 'jwt-token',
    name: 'JSON Web Token (JWT)',
    regex: /\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*\b/g,
    severity: 'high',
    message: 'Hardcoded JWT tokens could lead to session hijacking or unauthorized access.'
  },
  {
    id: 'slack-webhook-url',
    name: 'Slack Incoming Webhook URL',
    regex: /\bhttps:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8}\/B[A-Z0-9]{8}\/[A-Za-z0-9]{24}\b/g,
    severity: 'high',
    message: 'Slack webhook token URL leaked, exposing channel notification manipulation.'
  },
  {
    id: 'private-pem-key',
    name: 'Private Cryptographic Key (PEM)',
    regex: /-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/g,
    severity: 'critical',
    message: 'Hardcoded private key file content exposure compromised cryptographic operations.'
  },
  {
    id: 'mongodb-connection-string',
    name: 'MongoDB Connection URI with Password',
    regex: /\bmongodb(?:\+srv)?:\/\/[A-Za-z0-9-_]+:[A-Za-z0-9-_]+@[A-Za-z0-9.-]+\b/g,
    severity: 'critical',
    message: 'MongoDB connection string containing credential passwords leaked.'
  },
  {
    id: 'generic-api-key',
    name: 'Generic API Key / Secret',
    regex: /\b(?:key|secret|token|password|passwd|auth)\b\s*[:=]\s*["'`]([A-Za-z0-9-_\/\+=]{16,})["'`]/gi,
    severity: 'high',
    message: 'Potential hardcoded credential or access token detected.'
  }
];

function calculateEntropy(str) {
  if (!str) return 0;
  const len = str.length;
  const frequencies = {};
  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  let entropy = 0;
  for (const char in frequencies) {
    const p = frequencies[char] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function validateSecret(ruleId, secretValue) {
  if (ruleId === 'stripe-secret-key') {
    return {
      isValid: secretValue.startsWith('sk_live') || secretValue.startsWith('sk_test') || secretValue.startsWith('rk_live'),
      metadata: { environment: secretValue.includes('test') ? 'sandbox' : 'production' }
    };
  }
  if (ruleId === 'aws-access-key') {
    return {
      isValid: secretValue.length === 20 && (secretValue.startsWith('AKIA') || secretValue.startsWith('ASIA')),
      metadata: { keyType: secretValue.substring(0, 4) }
    };
  }
  if (ruleId === 'jwt-token') {
    const parts = secretValue.split('.');
    if (parts.length >= 2) {
      try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64').toString('utf8'));
        return { isValid: true, metadata: { payload, expired: payload.exp ? (payload.exp < Date.now() / 1000) : false } };
      } catch (e) {
        return { isValid: false, metadata: { error: 'Invalid base64 payload' } };
      }
    }
  }
  return { isValid: true, metadata: { type: 'unvalidated' } };
}

function scanFileForSecrets(filePath, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  SECRET_RULES.forEach((rule) => {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(code)) !== null) {
      const offset = match.index;
      let matchedString = match[0];
      let captureGroup = match[1] || match[0];

      const beforeMatch = code.substring(0, offset);
      const lineNum = beforeMatch.split('\n').length;
      const snippet = lines[lineNum - 1].trim();

      if (rule.id === 'generic-api-key') {
        const entropy = calculateEntropy(captureGroup);
        if (entropy < 3.8) continue;
      }

      const validation = validateSecret(rule.id, captureGroup);

      findings.push({
        id: generateFindingId('secret', relativePath, lineNum, rule.id),
        file: relativePath,
        line: lineNum,
        column: snippet.indexOf(captureGroup),
        ruleId: rule.id,
        severity: rule.severity,
        message: rule.message,
        codeSnippet: snippet,
        secretValue: captureGroup,
        validation: validation,
        exploitability: {
          score: rule.severity === 'critical' ? 9.5 : 8.5,
          level: 'practically exploitable',
          reasons: [
            `Exposed key in clear text: ${rule.name}.`,
            validation.isValid ? 'Credentials matching official syntax format specifications.' : 'Unverified API key signature.'
          ]
        }
      });
    }
  });

  return findings;
}

function scanGitHistory(projectRoot) {
  const findings = [];
  try {
    fs.accessSync(path.join(projectRoot, '.git'));
    const diff = execSync('git log -p -n 10', { cwd: projectRoot, encoding: 'utf8', stdio: 'pipe' });
    const lines = diff.split('\n');
    let currentCommit = '';
    let currentFile = '';

    lines.forEach((line, idx) => {
      if (line.startsWith('commit ')) {
        currentCommit = line.substring(7).trim();
      } else if (line.startsWith('+++ b/')) {
        currentFile = line.substring(6).trim();
      } else if (line.startsWith('+') && !line.startsWith('+++')) {
        const content = line.substring(1);
        SECRET_RULES.forEach((rule) => {
          rule.regex.lastIndex = 0;
          let match;
          while ((match = rule.regex.exec(content)) !== null) {
            let captureGroup = match[1] || match[0];
            if (rule.id === 'generic-api-key' && calculateEntropy(captureGroup) < 3.8) continue;

            findings.push({
              id: generateFindingId('git-secret', currentFile, idx, `${rule.id}-git`),
              file: currentFile,
              commit: currentCommit,
              line: idx,
              ruleId: `${rule.id}-git`,
              severity: rule.severity,
              message: `Secret leaked in Git history! Commit ${currentCommit.substring(0, 7)} introduces '${rule.name}'.`,
              codeSnippet: content.trim(),
              secretValue: captureGroup,
              validation: validateSecret(rule.id, captureGroup),
              exploitability: {
                score: 9.0,
                level: 'practically exploitable',
                reasons: ['Credential historical trace remains in git history logs. Reversion does not securely rotate keys.']
              }
            });
          }
        });
      }
    });
  } catch (e) {}
  return findings;
}

module.exports = {
  scanFileForSecrets,
  scanGitHistory,
  calculateEntropy
};
