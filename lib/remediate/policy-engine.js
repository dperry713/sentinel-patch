const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const walk = require('acorn-walk');

const DEFAULT_POLICY = {
  rules: {
    'no-secrets': 'error',
    'no-eval': 'error',
    'require-auth-middleware': 'error',
    'require-security-headers': 'warn'
  },
  minScore: 7.5
};

function evaluatePolicy(findings, projectRoot, policyFilePath = null) {
  let policy = DEFAULT_POLICY;

  const resolvedPath = policyFilePath || path.join(projectRoot, '.sentinel-policy.json');
  if (fs.existsSync(resolvedPath)) {
    try {
      policy = JSON.parse(fs.readFileSync(resolvedPath, 'utf8'));
    } catch (e) {}
  }

  const policyViolations = [];
  let helmetFound = false;

  const scanForSecurityHeaders = (dir) => {
    const files = fs.readdirSync(dir);
    for (const file of files) {
      const fullPath = path.join(dir, file);
      if (fs.statSync(fullPath).isDirectory()) {
        if (file === 'node_modules' || file === '.git' || file === '.sentinel') continue;
        scanForSecurityHeaders(fullPath);
      } else if (file.endsWith('.js') || file.endsWith('.ts')) {
        const content = fs.readFileSync(fullPath, 'utf8');
        if (content.includes('helmet(') || content.includes("require('helmet')") || content.includes('import helmet')) {
          helmetFound = true;
          break;
        }
      }
    }
  };

  try {
    scanForSecurityHeaders(projectRoot);
  } catch (e) {}

  findings.forEach((finding) => {
    if (finding.ruleId === 'rce-eval' && policy.rules['no-eval'] === 'error') {
      policyViolations.push({
        rule: 'no-eval',
        severity: 'error',
        message: `Security Policy Violation: eval() usage detected in ${finding.file} (Line ${finding.line}).`
      });
    }
    if (finding.ruleId.includes('secret') && policy.rules['no-secrets'] === 'error') {
      policyViolations.push({
        rule: 'no-secrets',
        severity: 'error',
        message: `Security Policy Violation: Hardcoded secret detected in ${finding.file} (Line ${finding.line}).`
      });
    }
  });

  if (!helmetFound && policy.rules['require-security-headers'] !== 'ignore') {
    policyViolations.push({
      rule: 'require-security-headers',
      severity: policy.rules['require-security-headers'] || 'warn',
      message: 'Security Policy Warning: Missing HTTP security header middleware (e.g. Helmet) in Express config.'
    });
  }

  const endpoints = [];
  const scanAuthMiddlewareInFiles = (dir) => {
    const files = fs.readdirSync(dir);
    for (const file of files) {
      const fullPath = path.join(dir, file);
      if (fs.statSync(fullPath).isDirectory()) {
        if (file === 'node_modules' || file === '.git' || file === '.sentinel') continue;
        scanAuthMiddlewareInFiles(fullPath);
      } else if (file.endsWith('.js') || file.endsWith('.ts')) {
        const code = fs.readFileSync(fullPath, 'utf8');
        let ast;
        try {
          ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'module' });
        } catch (err) {
          try {
            ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'script' });
          } catch (e) {
            continue;
          }
        }

        walk.simple(ast, {
          CallExpression(node) {
            if (node.callee && node.callee.type === 'MemberExpression') {
              const obj = node.callee.object.name;
              const prop = node.callee.property.name;
              if ((obj === 'app' || obj === 'router') && ['get', 'post', 'put', 'delete'].includes(prop)) {
                const urlNode = node.arguments[0];
                const urlPath = urlNode && urlNode.type === 'Literal' ? urlNode.value : 'Dynamic Route';
                
                let hasAuth = false;
                const middlewareArgs = node.arguments.slice(1, -1);
                
                if (node.arguments.length > 2) {
                  middlewareArgs.forEach((arg) => {
                    const argStr = code.substring(arg.start, arg.end);
                    if (argStr.toLowerCase().includes('auth') || argStr.toLowerCase().includes('protect') || argStr.toLowerCase().includes('session')) {
                      hasAuth = true;
                    }
                  });
                }

                endpoints.push({
                  path: urlPath,
                  method: prop.toUpperCase(),
                  file: path.relative(projectRoot, fullPath).replace(/\\/g, '/'),
                  line: node.loc.start.line,
                  secured: hasAuth
                });

                if (!hasAuth && policy.rules['require-auth-middleware'] === 'error') {
                  policyViolations.push({
                    rule: 'require-auth-middleware',
                    severity: 'error',
                    message: `Security Policy Violation: Endpoint ${prop.toUpperCase()} ${urlPath} in ${path.basename(fullPath)} (Line ${node.loc.start.line}) is missing authentication middleware.`
                  });
                }
              }
            }
          }
        });
      }
    }
  };

  try {
    scanAuthMiddlewareInFiles(projectRoot);
  } catch (e) {}

  let score = 10.0;
  if (findings.length > 0) {
    score -= findings.length * 0.8;
  }
  if (policyViolations.length > 0) {
    score -= policyViolations.filter(v => v.severity === 'error').length * 1.2;
    score -= policyViolations.filter(v => v.severity === 'warn').length * 0.4;
  }
  score = Math.max(1.0, score);

  const passes = score >= policy.minScore && !policyViolations.some(v => v.severity === 'error');

  return {
    passes,
    score: parseFloat(score.toFixed(1)),
    minRequiredScore: policy.minScore,
    violations: policyViolations,
    endpoints: endpoints
  };
}

module.exports = {
  evaluatePolicy
};
