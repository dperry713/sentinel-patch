const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function generateFindingId(prefix, file, line, ruleId) {
  const hash = crypto.createHash('md5').update(`${file}:${line}:${ruleId}`).digest('hex');
  return `${prefix}-${hash.substring(0, 8)}`;
}
const ruleEngine = require('../rules/rule-engine');

/**
 * Tree-sitter Go Taint Analyzer Walk
 */
function scanFile(filePath, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  try {
    const Parser = require('tree-sitter');
    const Go = require('tree-sitter-go');
    const parser = new Parser();
    parser.setLanguage(Go);

    const tree = parser.parse(code);
    const taintedVars = new Map(); // varName -> trace path array

    function walkNode(node) {
      if (node.type === 'short_var_declaration' || node.type === 'assignment_statement') {
        const left = node.child(0);
        const right = node.child(2);

        if (left && right) {
          const varName = left.text.trim();
          const valCode = code.substring(right.startIndex, right.endIndex);
          const startLine = left.startPosition.row + 1;

          if (ruleEngine.isSource('go', valCode)) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: Go HTTP query/form parameter input detected`
            };
            taintedVars.set(varName, [trace]);
          } else {
            for (const [taintedName, trace] of taintedVars.entries()) {
              if (valCode.includes(taintedName)) {
                const nextTrace = {
                  line: startLine,
                  snippet: lines[startLine - 1].trim(),
                  info: `Taint propagated to Go variable '${varName}'`
                };
                taintedVars.set(varName, [...trace, nextTrace]);
                break;
              }
            }
          }
        }
      }

      if (node.type === 'call_expression') {
        const functionNode = node.child(0);
        const argumentList = node.child(1);

        if (functionNode && argumentList) {
          const functionName = functionNode.text;
          const argText = argumentList.text;
          const startLine = functionNode.startPosition.row + 1;

          let matchedTaint = null;
          for (const [taintedName, trace] of taintedVars.entries()) {
            if (argText.includes(taintedName)) {
              matchedTaint = { name: taintedName, trace };
              break;
            }
          }

          if (matchedTaint) {
            const sink = getGoSinkDetails(functionName);
            if (sink) {
              const taintPath = [...matchedTaint.trace];
              taintPath.push({
                line: startLine,
                snippet: lines[startLine - 1].trim(),
                info: `Sink: Executed tainted data in Go sink (${sink.name})`
              });

              findings.push({
                id: generateFindingId('go', relativePath, startLine, sink.ruleId),
                file: relativePath,
                line: startLine,
                column: functionNode.startPosition.column,
                ruleId: sink.ruleId,
                severity: sink.severity,
                message: sink.message,
                codeSnippet: lines[startLine - 1].trim(),
                taintPath: taintPath,
                exploitability: {
                  score: 8.5,
                  level: 'practically exploitable',
                  reasons: [
                    'Go HTTP request handler context.',
                    `Tainted input reaches Go execution sink: ${sink.name}`
                  ]
                },
                nodeData: {
                  start: functionNode.startIndex,
                  end: argumentList.endIndex,
                  argName: matchedTaint.name
                }
              });
            }
          }
        }
      }

      for (let i = 0; i < node.childCount; i++) {
        walkNode(node.child(i));
      }
    }

    walkNode(tree.rootNode);
  } catch (err) {
    return scanFileFallback(filePath, projectRoot);
  }

  return findings;
}

function getGoSinkDetails(functionName) {
  const rule = ruleEngine.getSinkRule('go', functionName);
  if (!rule) return null;
  return {
    ruleId: rule.ruleId,
    name: functionName + '()',
    severity: rule.severity,
    message: rule.message
  };
}

/**
 * Fallback Regex AST line scan for Go
 */
function scanFileFallback(filePath, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  const taintedVars = new Map();

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const trimmed = line.trim();

    const isSrc = ruleEngine.isSource('go', trimmed);
    if (isSrc) {
      const assignMatch = trimmed.match(/(\w+)\s*:=\s*.*(?:URL\.Query\(\)\.Get|FormValue|Args)/);
      if (assignMatch) {
        const varName = assignMatch[1];
        taintedVars.set(varName, [{
          line: lineNum,
          snippet: trimmed,
          info: 'Source: Go HTTP query/form parameter input detected (Fallback Scan)'
        }]);
      }
    }

    for (const [taintedName, trace] of taintedVars.entries()) {
      const reassignMatch = trimmed.match(new RegExp(`(\\w+)\\s*:=\\s*.*${taintedName}`));
      if (reassignMatch && reassignMatch[1] !== taintedName) {
        const nextVar = reassignMatch[1];
        taintedVars.set(nextVar, [...trace, {
          line: lineNum,
          snippet: trimmed,
          info: `Taint propagated to Go variable '${nextVar}'`
        }]);
      }
    }

    for (const [taintedName, trace] of taintedVars.entries()) {
      const execMatch = trimmed.match(new RegExp(`\\b(db\\.Query|exec\\.Command|os\\.Open)\\s*\\(.*${taintedName}`));
      if (execMatch) {
        const functionName = execMatch[1];
        const sink = getGoSinkDetails(functionName);
        if (sink) {
          const taintPath = [...trace, {
            line: lineNum,
            snippet: trimmed,
            info: `Sink: Executed tainted data in Go sink (${sink.name})`
          }];

          findings.push({
            id: generateFindingId('go', relativePath, lineNum, sink.ruleId),
            file: relativePath,
            line: lineNum,
            column: line.indexOf(functionName),
            ruleId: sink.ruleId,
            severity: sink.severity,
            message: sink.message,
            codeSnippet: trimmed,
            taintPath: taintPath,
            exploitability: {
              score: 8.0,
              level: 'practically exploitable',
              reasons: ['Tainted input reaches Go sink (Fallback Scan).']
            },
            nodeData: { start: 0, end: 0, argName: taintedName }
          });
          break;
        }
      }
    }
  });

  return findings;
}

module.exports = {
  scanFile,
  scanFileFallback
};
