const fs = require('fs');
const path = require('path');
let Parser = null;
let Python = null;

try {
  Parser = require('tree-sitter');
  Python = require('tree-sitter-python');
} catch (e) {}

const BaseRewriter = require('./base-rewriter');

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

function findPythonNodeAtLine(code, line, ruleId) {
  if (!Parser || !Python) return null;
  const parser = new Parser();
  parser.setLanguage(Python);
  const tree = parser.parse(code);
  
  let targetNode = null;
  
  function walk(node) {
    if (!node) return;
    const startLine = node.startPosition.row + 1;
    if (startLine === line) {
      if (ruleId === 'sql-injection' || ruleId === 'rce-eval' || ruleId === 'path-traversal' || ruleId === 'xss-flask-template') {
        if (node.type === 'call') {
          targetNode = node;
          return;
        }
      }
      if (ruleId.startsWith('aws') || ruleId.startsWith('stripe') || ruleId.startsWith('jwt') || ruleId.startsWith('slack') || ruleId.startsWith('private') || ruleId.startsWith('mongodb') || ruleId.startsWith('generic')) {
        if (node.type === 'assignment' || node.type === 'string') {
          targetNode = node;
        }
      }
    }
    for (let i = 0; i < node.childCount; i++) {
      walk(node.child(i));
      if (targetNode) return;
    }
  }
  
  walk(tree.rootNode);
  return targetNode;
}

class PythonRewriter extends BaseRewriter {
  applyPatch(filePath, finding, candidateId = 'candidate-1') {
    const code = fs.readFileSync(filePath, 'utf8');

    // Dynamically align finding line number to current file state
    const currentLine = getCurrentLineNumber(code, finding.codeSnippet, finding.line);

    let start = undefined;
    let end = undefined;

    const dynamicNode = findPythonNodeAtLine(code, currentLine, finding.ruleId);
    if (dynamicNode) {
      start = dynamicNode.startIndex;
      end = dynamicNode.endIndex;
    }

    if (start === undefined || end === undefined) {
      start = finding.nodeData?.start;
      end = finding.nodeData?.end;
    }

    let patchedCode = code;
    let replacement = '';
    let nodeCode = '';

    if (start !== undefined && end !== undefined) {
      nodeCode = code.substring(start, end);
    }

    if (finding.ruleId === 'sql-injection') {
      const lines = code.split('\n');
      const lineIdx = currentLine - 1;
      const targetVar = finding.nodeData?.argName || 'query';

      let queryDefLineIdx = -1;
      for (let i = lineIdx - 1; i >= 0; i--) {
        if (lines[i].includes(`${targetVar} =`)) {
          queryDefLineIdx = i;
          break;
        }
      }

      if (queryDefLineIdx !== -1) {
        const defLine = lines[queryDefLineIdx];
        const formatMatch = defLine.match(/^(\s*\w+\s*=\s*(?:"[^"]*"|'[^']*'|f"[^"]*"|f'[^']*'))\s*%\s*(.+)$/);
        
        if (formatMatch) {
          const leftHandSideAndSql = formatMatch[1];
          const valPart = formatMatch[2].split('#')[0].trim();
          const sqlCleaned = leftHandSideAndSql.replace(/['"]%s['"]/g, '?').replace(/%s/g, '?');

          lines[queryDefLineIdx] = sqlCleaned;
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, (${valPart},)`);
          
          patchedCode = lines.join('\n');
          replacement = lines[lineIdx].trim();
        } else if (defLine.includes('%')) {
          const parts = defLine.split('%');
          const sqlPart = parts[0].replace(/%s/g, '?').replace(/'\?'/g, '?').replace(/'\?\s*'/g, '?');
          const valPart = parts[1].split('#')[0].trim(); // strip comments
          
          const eqIndex = defLine.indexOf('=');
          const leftHand = defLine.substring(0, eqIndex + 1);
          const rightHand = sqlPart.substring(sqlPart.indexOf('=') + 1).trim();

          lines[queryDefLineIdx] = `${leftHand} ${rightHand}`;
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, (${valPart},)`);
          
          patchedCode = lines.join('\n');
          replacement = lines[lineIdx].trim();
        } else if (defLine.includes('.format(')) {
          const formatIndex = defLine.indexOf('.format(');
          const sqlPart = defLine.substring(0, formatIndex).replace(/'\{\}'/g, '?').replace(/\{\}/g, '?').replace(/'\?\s*'/g, '?');
          const argsPart = defLine.substring(formatIndex + 8, defLine.lastIndexOf(')'));
          
          const eqIndex = defLine.indexOf('=');
          const leftHand = defLine.substring(0, eqIndex + 1);
          const rightHand = sqlPart.substring(sqlPart.indexOf('=') + 1).trim();

          lines[queryDefLineIdx] = `${leftHand} ${rightHand}`;
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, (${argsPart},)`);
          
          patchedCode = lines.join('\n');
          replacement = lines[lineIdx].trim();
        } else {
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, (${targetVar},)`);
          patchedCode = lines.join('\n');
        }
      } else {
        if (nodeCode && nodeCode.includes('%')) {
          const parts = nodeCode.split('%');
          const sqlPart = parts[0].replace(/%s/g, '?').replace(/'\?'/g, '?').replace(/'\?\s*'/g, '?');
          const valPart = parts[1].replace(/\)+$/, '').trim();
          replacement = `${sqlPart}, (${valPart},))`;
          patchedCode = code.substring(0, start) + replacement + code.substring(end);
        } else {
          const lines = code.split('\n');
          lines[lineIdx] = lines[lineIdx].replace(/\(([^)]+)\)/, '($1, (sanitize($1),))');
          patchedCode = lines.join('\n');
        }
      }
    } else if (finding.ruleId === 'rce-eval') {
      if (nodeCode) {
        replacement = nodeCode.replace(/\beval\(/g, 'ast.literal_eval(');
        patchedCode = code.substring(0, start) + replacement + code.substring(end);
      } else {
        const lines = code.split('\n');
        lines[currentLine - 1] = lines[currentLine - 1].replace(/\beval\(/, 'ast.literal_eval(');
        patchedCode = lines.join('\n');
      }
      if (!patchedCode.includes('import ast')) {
        patchedCode = 'import ast\n' + patchedCode;
      }
    } else if (finding.ruleId === 'path-traversal') {
      if (nodeCode) {
        replacement = nodeCode.replace(/\bopen\(([^,)]+)/, 'open(os.path.basename($1)');
        patchedCode = code.substring(0, start) + replacement + code.substring(end);
      } else {
        const lines = code.split('\n');
        lines[currentLine - 1] = lines[currentLine - 1].replace(/\bopen\(([^,)]+)/, 'open(os.path.basename($1)');
        patchedCode = lines.join('\n');
      }
      if (!patchedCode.includes('import os')) {
        patchedCode = 'import os\n' + patchedCode;
      }
    } else if (finding.ruleId === 'xss-flask-template') {
      if (nodeCode) {
        replacement = nodeCode.replace(/render_template_string\(([^)]+)\)/, 'render_template_string(html.escape($1))');
        patchedCode = code.substring(0, start) + replacement + code.substring(end);
      } else {
        const lines = code.split('\n');
        lines[currentLine - 1] = lines[currentLine - 1].replace(/render_template_string\(([^)]+)\)/, 'render_template_string(html.escape($1))');
        patchedCode = lines.join('\n');
      }
      if (!patchedCode.includes('import html')) {
        patchedCode = 'import html\n' + patchedCode;
      }
    } else if (finding.ruleId.startsWith('aws') || finding.ruleId.startsWith('stripe') || finding.ruleId.startsWith('jwt') || finding.ruleId.startsWith('slack') || finding.ruleId.startsWith('private') || finding.ruleId.startsWith('mongodb') || finding.ruleId.startsWith('generic')) {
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

      if (nodeCode) {
        replacement = nodeCode.replace(new RegExp(`['"\`]${secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`, 'g'), `os.environ.get('${envKey}')`);
        patchedCode = code.substring(0, start) + replacement + code.substring(end);
      } else {
        const lines = code.split('\n');
        lines[currentLine - 1] = lines[currentLine - 1].replace(new RegExp(`['"\`]${secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`, 'g'), `os.environ.get('${envKey}')`);
        patchedCode = lines.join('\n');
      }
      if (!patchedCode.includes('import os')) {
        patchedCode = 'import os\n' + patchedCode;
      }
    }

    fs.writeFileSync(filePath, patchedCode, 'utf8');
    return { success: true, original: nodeCode || finding.codeSnippet, patched: replacement || 'Remediated' };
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
}

module.exports = PythonRewriter;
