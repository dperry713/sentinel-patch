const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const BaseRewriter = require('./base-rewriter');

const ESCAPE_HTML_HELPER = `
function escapeHtml(val) {
  if (typeof val !== 'string') {
    if (val && typeof val === 'object') {
      try { return JSON.stringify(val); } catch(e) {}
    }
    return val;
  }
  return val.replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
}
`;

function getCurrentLineNumber(code, originalSnippet, originalLineNum) {
  const lines = code.split('\n');
  const target = originalSnippet.trim();
  if (!target) return originalLineNum;

  // Search in a window around originalLineNum
  const maxSearch = Math.max(lines.length, 50);
  for (let offset = 0; offset < maxSearch; offset++) {
    if (originalLineNum - 1 + offset < lines.length && lines[originalLineNum - 1 + offset].trim().includes(target)) {
      return originalLineNum + offset;
    }
    if (originalLineNum - 1 - offset >= 0 && lines[originalLineNum - 1 - offset].trim().includes(target)) {
      return originalLineNum - offset;
    }
  }
  return originalLineNum;
}

function findNodeAtLine(ast, line, ruleId) {
  let targetNode = null;
  
  function walk(node) {
    if (!node) return;
    if (node.loc && node.loc.start.line === line) {
      if (ruleId === 'sql-injection' || ruleId === 'rce-eval' || ruleId === 'path-traversal' || ruleId === 'xss-response-send') {
        if (node.type === 'CallExpression') {
          targetNode = node;
          return;
        }
      }
      if (ruleId === 'xss-innerhtml') {
        if (node.type === 'AssignmentExpression') {
          targetNode = node;
          return;
        }
      }
      if (ruleId.startsWith('aws') || ruleId.startsWith('stripe') || ruleId.startsWith('jwt') || ruleId.startsWith('slack') || ruleId.startsWith('private') || ruleId.startsWith('mongodb') || ruleId.startsWith('generic')) {
        if (node.type === 'VariableDeclarator' || node.type === 'AssignmentExpression' || node.type === 'Literal') {
          targetNode = node;
        }
      }
    }
    
    for (const key in node) {
      const child = node[key];
      if (child && typeof child === 'object') {
        if (Array.isArray(child)) {
          for (const c of child) {
            walk(c);
            if (targetNode) return;
          }
        } else {
          walk(child);
          if (targetNode) return;
        }
      }
    }
  }
  
  walk(ast);
  return targetNode;
}

class JavaScriptRewriter extends BaseRewriter {
  applyPatch(filePath, finding, candidateId = 'candidate-1') {
    const code = fs.readFileSync(filePath, 'utf8');
    
    // Dynamically align finding line number to current file state
    const currentLine = getCurrentLineNumber(code, finding.codeSnippet, finding.line);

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

    let start = undefined;
    let end = undefined;

    const dynamicNode = findNodeAtLine(ast, currentLine, finding.ruleId);
    if (dynamicNode) {
      start = dynamicNode.start;
      end = dynamicNode.end;
    }

    if (start === undefined || end === undefined) {
      const findingWithAlignedLine = { ...finding, line: currentLine };
      return this.applyLineFallbackPatch(filePath, findingWithAlignedLine, candidateId);
    }

    const nodeCode = code.substring(start, end);
    let replacement = '';

    if (finding.ruleId === 'sql-injection') {
      if (candidateId === 'candidate-1') {
        replacement = this.rewriteSQLParameterization(nodeCode, finding);
      } else if (candidateId === 'candidate-2') {
        replacement = this.rewriteSQLEscaping(nodeCode, finding);
      }
    } else if (finding.ruleId === 'xss-innerhtml') {
      if (candidateId === 'candidate-1' || candidateId === 'candidate-3') {
        replacement = this.rewriteInnerHTMLToTextContent(nodeCode);
      } else if (candidateId === 'candidate-2') {
        replacement = this.rewriteInnerHTMLDOMPurify(nodeCode);
      }
    } else if (finding.ruleId === 'rce-eval') {
      replacement = nodeCode.replace(/\beval\s*\(/g, 'JSON.parse(');
    } else if (finding.ruleId === 'path-traversal') {
      replacement = this.rewritePathTraversal(nodeCode, finding);
    } else if (finding.ruleId === 'xss-response-send') {
      replacement = this.rewriteXssResponseSend(nodeCode, finding);
    } else if (finding.ruleId.startsWith('aws') || finding.ruleId.startsWith('stripe') || finding.ruleId.startsWith('jwt') || finding.ruleId.startsWith('slack') || finding.ruleId.startsWith('private') || finding.ruleId.startsWith('mongodb') || finding.ruleId.startsWith('generic')) {
      replacement = this.rewriteSecretLiteral(nodeCode, finding, filePath);
    }

    if (!replacement) {
      const findingWithAlignedLine = { ...finding, line: currentLine };
      return this.applyLineFallbackPatch(filePath, findingWithAlignedLine, candidateId);
    }

    let patchedCode = code.substring(0, start) + replacement + code.substring(end);

    // Inject required modules if missing
    if (finding.ruleId === 'xss-innerhtml' && candidateId === 'candidate-2') {
      if (!patchedCode.includes("require('dompurify')") && !patchedCode.includes('import DOMPurify')) {
        patchedCode = `const DOMPurify = require('dompurify');\n` + patchedCode;
        this.injectDependencyToPackageJson(path.dirname(filePath), 'dompurify', '^3.0.0');
      }
    }

    if (finding.ruleId === 'path-traversal') {
      if (!patchedCode.includes("require('path')") && !patchedCode.includes('import path')) {
        patchedCode = `const path = require('path');\n` + patchedCode;
      }
    }

    if (patchedCode.includes('escapeHtml(') && !patchedCode.includes('function escapeHtml')) {
      patchedCode = ESCAPE_HTML_HELPER + '\n' + patchedCode;
    }

    fs.writeFileSync(filePath, patchedCode, 'utf8');
    return { success: true, original: nodeCode, patched: replacement };
  }

  rewriteSQLParameterization(nodeCode, finding) {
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

  rewriteSQLEscaping(nodeCode, finding) {
    try {
      const argName = finding.nodeData.argName || 'input';
      return nodeCode.replace(new RegExp(`\\b${argName}\\b`, 'g'), `db.escape(${argName})`);
    } catch (e) {}
    return null;
  }

  rewriteInnerHTMLToTextContent(nodeCode) {
    return nodeCode.replace(/\.innerHTML\s*=/g, '.textContent =');
  }

  rewriteInnerHTMLDOMPurify(nodeCode) {
    const assignmentIdx = nodeCode.indexOf('=');
    if (assignmentIdx === -1) return null;
    const leftHand = nodeCode.substring(0, assignmentIdx).trim();
    const rightHand = nodeCode.substring(assignmentIdx + 1).trim();
    return `${leftHand} = DOMPurify.sanitize(${rightHand})`;
  }

  rewritePathTraversal(nodeCode, finding) {
    try {
      const callAst = acorn.parse(nodeCode, { ecmaVersion: 'latest' }).body[0].expression;
      if (callAst.type !== 'CallExpression' || callAst.arguments.length === 0) return null;

      const fsCallName = nodeCode.substring(0, nodeCode.indexOf('('));
      const arg = callAst.arguments[0];
      const argCode = nodeCode.substring(arg.start, arg.end);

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

  rewriteXssResponseSend(nodeCode, finding) {
    try {
      const callAst = acorn.parse(nodeCode, { ecmaVersion: 'latest' }).body[0].expression;
      if (callAst.type !== 'CallExpression' || callAst.arguments.length === 0) return null;

      const resSendName = nodeCode.substring(0, nodeCode.indexOf('('));
      const arg = callAst.arguments[0];
      const argCode = nodeCode.substring(arg.start, arg.end);

      return `${resSendName}(escapeHtml(${argCode}))`;
    } catch (e) {}
    return null;
  }

  rewriteSecretLiteral(nodeCode, finding, filePath) {
    const secret = finding.secretValue;
    const projectRoot = this.projectRoot || path.dirname(filePath);
    const envKey = this.getEnvKeyForSecret(finding.ruleId);

    const envPath = path.join(projectRoot, '.env');
    let envContent = '';
    if (fs.existsSync(envPath)) {
      envContent = fs.readFileSync(envPath, 'utf8');
    }
    if (!envContent.includes(envKey)) {
      envContent += `\n# Added by SentinelPatch Auto-Remediation\n${envKey}=${secret}\n`;
      fs.writeFileSync(envPath, envContent, 'utf8');
    }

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

  getEnvKeyForSecret(ruleId) {
    if (ruleId.startsWith('aws')) return 'AWS_ACCESS_KEY_ID';
    if (ruleId.startsWith('stripe')) return 'STRIPE_SECRET_KEY';
    if (ruleId.startsWith('jwt')) return 'JWT_SECRET_TOKEN';
    if (ruleId.startsWith('slack')) return 'SLACK_WEBHOOK_URL';
    if (ruleId.startsWith('private')) return 'PRIVATE_PEM_KEY';
    if (ruleId.startsWith('mongodb')) return 'MONGODB_URI';
    return 'APP_API_SECRET_KEY';
  }

  injectDependencyToPackageJson(projectRoot, pkgName, version) {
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

  applyLineFallbackPatch(filePath, finding, candidateId) {
    const code = fs.readFileSync(filePath, 'utf8');
    const lines = code.split('\n');
    const lineIdx = finding.line - 1;
    if (lineIdx < 0 || lineIdx >= lines.length) {
      return { success: false, error: 'Aligned line number out of range.' };
    }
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
      patchedLine = originalLine.replace(/fs\.(?:readFile|readFileSync|createReadStream)\(([^)]+)\)/, (match, p1) => {
        return match.replace(p1, `path.basename(${p1})`);
      });
    } else if (finding.ruleId === 'xss-response-send') {
      patchedLine = originalLine.replace(/(res\.send|res\.write)\(([^)]+)\)/, (match, p1, p2) => {
        return `${p1}(escapeHtml(${p2}))`;
      });
    }

    if (patchedLine === originalLine) {
      return { success: false, error: 'Fallback patching failed to apply any change.' };
    }

    lines[lineIdx] = patchedLine;
    
    let patchedCode = lines.join('\n');
    if (finding.ruleId === 'xss-innerhtml' && candidateId === 'candidate-2') {
      if (!patchedCode.includes("require('dompurify')") && !patchedCode.includes('import DOMPurify')) {
        patchedCode = `const DOMPurify = require('dompurify');\n` + patchedCode;
        this.injectDependencyToPackageJson(path.dirname(filePath), 'dompurify', '^3.0.0');
      }
    }

    if (finding.ruleId === 'path-traversal') {
      if (!patchedCode.includes("require('path')") && !patchedCode.includes('import path')) {
        patchedCode = `const path = require('path');\n` + patchedCode;
      }
    }

    if (patchedCode.includes('escapeHtml(') && !patchedCode.includes('function escapeHtml')) {
      patchedCode = ESCAPE_HTML_HELPER + '\n' + patchedCode;
    }

    fs.writeFileSync(filePath, patchedCode, 'utf8');
    return { success: true, original: originalLine, patched: patchedLine };
  }
}

module.exports = JavaScriptRewriter;
