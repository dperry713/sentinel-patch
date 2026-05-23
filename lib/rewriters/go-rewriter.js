const fs = require('fs');
const path = require('path');
const BaseRewriter = require('./base-rewriter');

class GoRewriter extends BaseRewriter {
  applyPatch(filePath, finding, candidateId = 'candidate-1') {
    const code = fs.readFileSync(filePath, 'utf8');
    const lines = code.split('\n').map(l => l.endsWith('\r') ? l.substring(0, l.length - 1) : l);
    const isCrlf = code.includes('\r\n');

    const currentLine = finding.line;
    const lineIdx = currentLine - 1;

    let patchedCode = code;
    let replacement = '';
    let nodeCode = '';

    if (finding.ruleId === 'sql-injection') {
      const targetVar = finding.nodeData?.argName || 'query';
      let queryDefLineIdx = -1;

      // Scan backwards for query assignment
      for (let i = lineIdx - 1; i >= 0; i--) {
        if (lines[i].includes(`${targetVar} :=`) || lines[i].includes(`${targetVar} =`)) {
          queryDefLineIdx = i;
          break;
        }
      }

      if (queryDefLineIdx !== -1) {
        const defLine = lines[queryDefLineIdx];
        // Match fmt.Sprintf("SELECT ... = '%s'", args)
        const formatMatch = defLine.match(/^(\s*\w+\s*:=\s*)fmt\.Sprintf\((?:"([^"]*)"|'([^']*)')\s*,\s*(.+)\)$/);

        if (formatMatch) {
          const indentAndLhs = formatMatch[1];
          const sqlTemplate = formatMatch[2] || formatMatch[3];
          const valPart = formatMatch[4].trim();

          // Replace '%s' or %s with ? for parameterized placeholder
          const sqlCleaned = sqlTemplate.replace(/['"]%s['"]/g, '?').replace(/%s/g, '?');
          lines[queryDefLineIdx] = `${indentAndLhs}"${sqlCleaned}"`;

          // Replace db.Query(query) with db.Query(query, valPart)
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, ${valPart}`);
          
          patchedCode = lines.join(isCrlf ? '\r\n' : '\n');
          replacement = lines[lineIdx].trim();
        } else {
          // If no fmt.Sprintf, just fallback
          lines[lineIdx] = lines[lineIdx].replace(new RegExp(`\\b${targetVar}\\b`), `${targetVar}, sanitize(${targetVar})`);
          patchedCode = lines.join(isCrlf ? '\r\n' : '\n');
        }
      }
    } else if (finding.ruleId === 'path-traversal') {
      // os.Open(fileName) -> os.Open(filepath.Base(fileName))
      const line = lines[lineIdx];
      if (line.includes('os.Open(')) {
        lines[lineIdx] = line.replace(/os\.Open\(([^)]+)\)/, 'os.Open(filepath.Base($1))');
        patchedCode = lines.join(isCrlf ? '\r\n' : '\n');

        // Ensure "path/filepath" is imported
        if (!patchedCode.includes('"path/filepath"')) {
          if (patchedCode.includes('import (')) {
            patchedCode = patchedCode.replace('import (', 'import (\n\t"path/filepath"');
          } else {
            patchedCode = patchedCode.replace('package main', 'package main\n\nimport "path/filepath"');
          }
        }
        replacement = lines[lineIdx].trim();
      }
    } else if (finding.ruleId.startsWith('aws') || finding.ruleId.startsWith('stripe') || finding.ruleId.startsWith('jwt') || finding.ruleId.startsWith('slack') || finding.ruleId.startsWith('private') || finding.ruleId.startsWith('mongodb') || finding.ruleId.startsWith('generic')) {
      const secret = finding.secretValue;
      const projectRoot = this.projectRoot || path.dirname(filePath);
      const envKey = this.getEnvKeyForSecret(finding.ruleId);

      // 1. Write to .env
      const envPath = path.join(projectRoot, '.env');
      let envContent = '';
      if (fs.existsSync(envPath)) {
        envContent = fs.readFileSync(envPath, 'utf8');
      }
      if (!envContent.includes(envKey)) {
        envContent += `\n# Added by SentinelPatch Auto-Remediation\n${envKey}="${secret}"\n`;
        fs.writeFileSync(envPath, envContent, 'utf8');
      }

      // 2. Add .env to .gitignore
      const gitignorePath = path.join(projectRoot, '.gitignore');
      let gitignoreContent = '';
      if (fs.existsSync(gitignorePath)) {
        gitignoreContent = fs.readFileSync(gitignorePath, 'utf8');
      }
      if (!gitignoreContent.includes('.env')) {
        gitignoreContent += '\n.env\n';
        fs.writeFileSync(gitignorePath, gitignoreContent, 'utf8');
      }

      // 3. Replace secret string in Go code
      const line = lines[lineIdx];
      // Match `var Key = "secret"` or `Key := "secret"` or similar backticks/quotes
      const escapeRegex = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      lines[lineIdx] = line.replace(new RegExp(`['"\`]${escapeRegex}['"\`]`, 'g'), `os.Getenv("${envKey}")`);
      patchedCode = lines.join(isCrlf ? '\r\n' : '\n');
      replacement = lines[lineIdx].trim();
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

module.exports = GoRewriter;
