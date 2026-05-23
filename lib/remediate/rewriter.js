const fs = require('fs');
const path = require('path');
const acorn = require('acorn');

/**
 * Rewrites a code file based on AST analysis findings.
 * Supports multiple remediation strategies via candidateId.
 */
function applySemanticPatch(filePath, finding, candidateId = 'candidate-1') {
  const code = fs.readFileSync(filePath, 'utf8');
  let ast;
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'module' });
  } catch (err) {
    try {
      ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'script' });
    } catch (parseErr) {
      return { success: false, error: 'Failed to parse code for rewriting: ' + parseErr.message };
    }
  }

  const { start, end } = finding.nodeData || {};
  if (start === undefined || end === undefined) {
    return applyLineFallbackPatch(filePath, finding, candidateId);
  }

  const nodeCode = code.substring(start, end);
  let replacement = '';

  if (finding.ruleId === 'sql-injection') {
    if (candidateId === 'candidate-1') {
      replacement = rewriteSQLParameterization(nodeCode, finding);
    } else if (candidateId === 'candidate-2') {
      replacement = rewriteSQLEscaping(nodeCode, finding);
    }
  } else if (finding.ruleId === 'xss-innerhtml') {
    if (candidateId === 'candidate-1' || candidateId === 'candidate-3') {
      replacement = rewriteInnerHTMLToTextContent(nodeCode);
    } else if (candidateId === 'candidate-2') {
      replacement = rewriteInnerHTMLDOMPurify(nodeCode, filePath);
    }
  } else if (finding.ruleId === 'rce-eval') {
    replacement = nodeCode.replace(/\beval\s*\(/g, 'JSON.parse(');
  } else if (finding.ruleId === 'path-traversal') {
    replacement = rewritePathTraversal(nodeCode, finding, filePath);
  } else if (finding.ruleId.startsWith('aws') || finding.ruleId.startsWith('stripe') || finding.ruleId.startsWith('jwt') || finding.ruleId.startsWith('slack') || finding.ruleId.startsWith('private') || finding.ruleId.startsWith('mongodb') || finding.ruleId.startsWith('generic')) {
    replacement = rewriteSecretLiteral(nodeCode, finding, filePath);
  }

  if (!replacement) {
    return applyLineFallbackPatch(filePath, finding, candidateId);
  }

  let patchedCode = code.substring(0, start) + replacement + code.substring(end);

  // Inject required modules if missing
  if (finding.ruleId === 'xss-innerhtml' && candidateId === 'candidate-2') {
    if (!patchedCode.includes('require(\'dompurify\')') && !patchedCode.includes('import DOMPurify')) {
      patchedCode = `const DOMPurify = require('dompurify');\n` + patchedCode;
      injectDependencyToPackageJson(path.dirname(filePath), 'dompurify', '^3.0.0');
    }
  }

  // Inject path module if path-traversal remediation was applied
  if (finding.ruleId === 'path-traversal') {
    if (!patchedCode.includes('require(\'path\')') && !patchedCode.includes('import path')) {
      patchedCode = `const path = require('path');\n` + patchedCode;
    }
  }

  fs.writeFileSync(filePath, patchedCode, 'utf8');
  return { success: true, original: nodeCode, patched: replacement };
}

function rewriteSQLParameterization(nodeCode, finding) {
  try {
    const callAst = acorn.parse(nodeCode, { ecmaVersion: 'latest' }).body[0].expression;
    if (callAst.type !== 'CallExpression' || callAst.arguments.length === 0) return null;

    const dbQueryName = nodeCode.substring(0, nodeCode.indexOf('('));
    const arg = callAst.arguments[0];

    if (arg.type === 'BinaryExpression' && arg.operator === '+') {
      const parts = [];
      const params = [];
      
      function flattenBinary(binNode) {
        if (binNode.type === 'BinaryExpression' && binNode.operator === '+') {
          flattenBinary(binNode.left);
          flattenBinary(binNode.right);
        } else if (binNode.type === 'Literal') {
          parts.push(binNode.value);
        } else {
          parts.push('?');
          params.push(nodeCode.substring(binNode.start, binNode.end));
        }
      }
      
      flattenBinary(arg);
      const queryStr = parts.join('');
      return `${dbQueryName}('${queryStr}', [${params.join(', ')}])`;
    }

    if (arg.type === 'TemplateLiteral') {
      const queryParts = [];
      const params = [];
      
      arg.quasis.forEach((element, idx) => {
        queryParts.push(element.value.raw);
        if (idx < arg.expressions.length) {
          queryParts.push('?');
          const expr = arg.expressions[idx];
          params.push(nodeCode.substring(expr.start, expr.end));
        }
      });

      const queryStr = queryParts.join('');
      return `${dbQueryName}('${queryStr}', [${params.join(', ')}])`;
    }
  } catch (e) {}
  return null;
}

function rewriteSQLEscaping(nodeCode, finding) {
  try {
    const callAst = acorn.parse(nodeCode, { ecmaVersion: 'latest' }).body[0].expression;
    if (callAst.type !== 'CallExpression' || callAst.arguments.length === 0) return null;

    const argName = finding.nodeData.argName || 'input';
    return nodeCode.replace(new RegExp(`\\b${argName}\\b`, 'g'), `db.escape(${argName})`);
  } catch (e) {}
  return null;
}

function rewriteInnerHTMLToTextContent(nodeCode) {
  return nodeCode.replace(/\.innerHTML\s*=/g, '.textContent =');
}

function rewriteInnerHTMLDOMPurify(nodeCode) {
  const assignmentIdx = nodeCode.indexOf('=');
  if (assignmentIdx === -1) return null;
  const leftHand = nodeCode.substring(0, assignmentIdx).trim();
  const rightHand = nodeCode.substring(assignmentIdx + 1).trim();
  return `${leftHand} = DOMPurify.sanitize(${rightHand})`;
}

/**
 * Path Traversal AST transformation Strategy:
 * fs.readFile(userInput) -> fs.readFile(path.basename(userInput))
 */
function rewritePathTraversal(nodeCode, finding) {
  try {
    const callAst = acorn.parse(nodeCode, { ecmaVersion: 'latest' }).body[0].expression;
    if (callAst.type !== 'CallExpression' || callAst.arguments.length === 0) return null;

    const fsCallName = nodeCode.substring(0, nodeCode.indexOf('('));
    const arg = callAst.arguments[0];
    const argCode = nodeCode.substring(arg.start, arg.end);

    // Wrap argument inside path.basename(arg)
    const remainingArgs = callAst.arguments.slice(1);
    const remainingArgsCode = remainingArgs.map(a => nodeCode.substring(a.start, a.end));
    
    let argsJoined = `path.basename(${argCode})`;
    if (remainingArgsCode.length > 0) {
      argsJoined += `, ${remainingArgsCode.join(', ')}`;
    }

    return `${fsCallName}(${argsJoined})`;
  } catch (e) {}
  return null;
}

function rewriteSecretLiteral(nodeCode, finding, filePath) {
  const secret = finding.secretValue;
  const projectRoot = path.dirname(filePath);
  const envKey = getEnvKeyForSecret(finding.ruleId);

  // Write secret to .env
  const envPath = path.join(projectRoot, '.env');
  let envContent = '';
  if (fs.existsSync(envPath)) {
    envContent = fs.readFileSync(envPath, 'utf8');
  }
  if (!envContent.includes(envKey)) {
    envContent += `\n# Added by SentinelPatch Auto-Remediation\n${envKey}=${secret}\n`;
    fs.writeFileSync(envPath, envContent, 'utf8');
  }

  // Gitignore .env check
  const gitignorePath = path.join(projectRoot, '.gitignore');
  let gitignoreContent = '';
  if (fs.existsSync(gitignorePath)) {
    gitignoreContent = fs.readFileSync(gitignorePath, 'utf8');
  }
  if (!gitignoreContent.includes('.env')) {
    gitignoreContent += '\n.env\n';
    fs.writeFileSync(gitignorePath, gitignoreContent, 'utf8');
  }

  return nodeCode.replace(new RegExp(`['"\`]${secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`, 'g'), `process.env.${envKey}`);
}

function getEnvKeyForSecret(ruleId) {
  if (ruleId.startsWith('aws')) return 'AWS_ACCESS_KEY_ID';
  if (ruleId.startsWith('stripe')) return 'STRIPE_SECRET_KEY';
  if (ruleId.startsWith('jwt')) return 'JWT_SECRET_TOKEN';
  if (ruleId.startsWith('slack')) return 'SLACK_WEBHOOK_URL';
  if (ruleId.startsWith('private')) return 'PRIVATE_PEM_KEY';
  if (ruleId.startsWith('mongodb')) return 'MONGODB_URI';
  return 'APP_API_SECRET_KEY';
}

function injectDependencyToPackageJson(projectRoot, pkgName, version) {
  const packageJsonPath = path.join(projectRoot, 'package.json');
  if (fs.existsSync(packageJsonPath)) {
    try {
      const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
      if (!packageJson.dependencies) packageJson.dependencies = {};
      if (!packageJson.dependencies[pkgName]) {
        packageJson.dependencies[pkgName] = version;
        fs.writeFileSync(packageJsonPath, JSON.stringify(packageJson, null, 2), 'utf8');
      }
    } catch (e) {}
  }
}

function applyLineFallbackPatch(filePath, finding, candidateId) {
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const lineIdx = finding.line - 1;
  const originalLine = lines[lineIdx];

  let patchedLine = originalLine;
  if (finding.ruleId === 'xss-innerhtml') {
    if (candidateId === 'candidate-2') {
      const eqIdx = originalLine.indexOf('=');
      if (eqIdx !== -1) {
        const left = originalLine.substring(0, eqIdx).trim();
        const right = originalLine.substring(eqIdx + 1).trim();
        patchedLine = `${left} = DOMPurify.sanitize(${right})`;
      }
    } else {
      patchedLine = originalLine.replace(/\.innerHTML\s*=/, '.textContent =');
    }
  } else if (finding.ruleId === 'rce-eval') {
    patchedLine = originalLine.replace(/\beval\(/, 'JSON.parse(');
  } else if (finding.ruleId === 'path-traversal') {
    // Basic line fallback for path traversal
    patchedLine = originalLine.replace(/fs\.(?:readFile|readFileSync|createReadStream)\(([^)]+)\)/, (match, p1) => {
      return match.replace(p1, `path.basename(${p1})`);
    });
  }

  if (patchedLine === originalLine) {
    return { success: false, error: 'Fallback patching failed to apply any change.' };
  }

  lines[lineIdx] = patchedLine;
  
  let patchedCode = lines.join('\n');
  if (finding.ruleId === 'xss-innerhtml' && candidateId === 'candidate-2') {
    if (!patchedCode.includes('require(\'dompurify\')') && !patchedCode.includes('import DOMPurify')) {
      patchedCode = `const DOMPurify = require('dompurify');\n` + patchedCode;
      injectDependencyToPackageJson(path.dirname(filePath), 'dompurify', '^3.0.0');
    }
  }

  if (finding.ruleId === 'path-traversal') {
    if (!patchedCode.includes('require(\'path\')') && !patchedCode.includes('import path')) {
      patchedCode = `const path = require('path');\n` + patchedCode;
    }
  }

  fs.writeFileSync(filePath, patchedCode, 'utf8');
  return { success: true, original: originalLine, patched: patchedLine };
}

module.exports = {
  applySemanticPatch
};
