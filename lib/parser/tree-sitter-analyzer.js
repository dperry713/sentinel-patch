const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function generateFindingId(prefix, file, line, ruleId) {
  const hash = crypto.createHash('md5').update(`${file}:${line}:${ruleId}`).digest('hex');
  return `${prefix}-${hash.substring(0, 8)}`;
}

let Parser = null;
try {
  Parser = require('tree-sitter');
} catch (e) {
  // If tree-sitter cannot be loaded, client handles fallback
}
const ruleEngine = require('../rules/rule-engine');

/**
 * Universal Tree-sitter AST Taint Analyzer
 */
function analyzeWithTreeSitter(filePath, language, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  if (!Parser) {
    throw new Error('Tree-sitter parser is not available.');
  }

  const parser = new Parser();
  let grammar = null;

  if (language === 'javascript') {
    grammar = require('tree-sitter-javascript');
  } else if (language === 'python') {
    grammar = require('tree-sitter-python');
  } else {
    throw new Error(`Unsupported Tree-sitter language parsing request: ${language}`);
  }

  parser.setLanguage(grammar);
  const tree = parser.parse(code);

  const taintedVars = new Map(); // name -> trace array
  let hasExpressRoutes = false;
  let isPublicApi = false;

  // Walk the AST nodes
  function walk(node) {
    if (!node) return;

    const type = node.type;
    const startLine = node.startPosition.row + 1;
    const text = node.text;

    // LANGUAGE: JAVASCRIPT
    if (language === 'javascript') {
      // Trace express router exposure
      if (type === 'call_expression') {
        const callee = node.child(0);
        if (callee && callee.type === 'member_expression') {
          const obj = callee.child(0)?.text;
          const prop = callee.child(2)?.text; // tree-sitter member expression: obj . prop
          if ((obj === 'app' || obj === 'router') && ['get', 'post', 'put', 'delete', 'use'].includes(prop)) {
            hasExpressRoutes = true;
            const arg0 = node.child(1)?.child(1); // Call expression: callee(arguments)
            if (arg0 && arg0.type === 'string') {
              const urlPath = arg0.text.replace(/['"`]/g, '');
              if (urlPath.startsWith('/api') || urlPath.startsWith('/public') || urlPath === '/') {
                isPublicApi = true;
              }
            }
          }
        }
      }

      // Variable Declarators: const x = req.query.id
      if (type === 'variable_declarator') {
        const left = node.child(0); // Identifier
        const right = node.child(2); // Value
        
        if (left && right) {
          const varName = left.text;
          const rightText = right.text;

          if (ruleEngine.isSource('javascript', rightText)) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: User input detected via ${rightText.match(/req\.\w+|process\.argv/)?.[0] || 'request parameters'}`
            };
            taintedVars.set(varName, [trace]);
          } else {
            // Check propagation
            for (const [taintedName, trace] of taintedVars.entries()) {
              if (rightText.includes(taintedName)) {
                const nextTrace = {
                  line: startLine,
                  snippet: lines[startLine - 1].trim(),
                  info: `Taint propagated to JS variable '${varName}'`
                };
                taintedVars.set(varName, [...trace, nextTrace]);
                break;
              }
            }
          }
        }
      }

      // Assignments: x = req.query.id or x = y
      if (type === 'assignment_expression') {
        const left = node.child(0);
        const right = node.child(2);

        if (left && right) {
          const varName = left.text;
          const rightText = right.text;

          if (ruleEngine.isSource('javascript', rightText)) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: User input assigned to '${varName}'`
            };
            taintedVars.set(varName, [trace]);
          } else {
            // Check propagation
            for (const [taintedName, trace] of taintedVars.entries()) {
              if (rightText.includes(taintedName)) {
                const nextTrace = {
                  line: startLine,
                  snippet: lines[startLine - 1].trim(),
                  info: `Taint re-assigned/propagated to JS variable '${varName}'`
                };
                taintedVars.set(varName, [...trace, nextTrace]);
                break;
              }
            }
          }

          // Static DOM XSS: element.innerHTML = tainted
          if (left.type === 'member_expression' && left.text.endsWith('.innerHTML')) {
            let matchedTaint = null;
            for (const [tName, trace] of taintedVars.entries()) {
              if (rightText.includes(tName)) {
                matchedTaint = { name: tName, trace };
                break;
              }
            }
            
            const lineNum = left.startPosition.row + 1;
            findings.push({
              id: generateFindingId('vuln', relativePath, lineNum, 'xss-innerhtml'),
              file: relativePath,
              line: lineNum,
              column: left.startPosition.column,
              ruleId: 'xss-innerhtml',
              severity: 'high',
              message: 'Direct DOM write via innerHTML could lead to Cross-Site Scripting (XSS).',
              codeSnippet: lines[lineNum - 1].trim(),
              taintPath: matchedTaint ? [...matchedTaint.trace, {
                line: lineNum,
                snippet: lines[lineNum - 1].trim(),
                info: 'Sink: HTML elements assigned user input directly'
              }] : [{
                line: lineNum,
                snippet: lines[lineNum - 1].trim(),
                info: 'Static assignment to innerHTML detected.'
              }],
              exploitability: {
                score: matchedTaint ? 8.0 : 6.0,
                level: matchedTaint ? 'practically exploitable' : 'theoretical vulnerability',
                reasons: ['Static HTML assignment target.']
              },
              nodeData: {
                start: node.startIndex,
                end: node.endIndex
              }
            });
          }
        }
      }

      // Call Expressions: db.query() or res.send()
      if (type === 'call_expression') {
        const callee = node.child(0);
        const argumentList = node.child(1);

        if (callee && argumentList) {
          const calleeText = callee.text;
          const argText = argumentList.text;

          let matchedTaint = null;
          for (const [taintedName, trace] of taintedVars.entries()) {
            if (argText.includes(taintedName)) {
              matchedTaint = { name: taintedName, trace };
              break;
            }
          }

          if (matchedTaint) {
            const sink = getJsSinkDetails(calleeText);
            if (sink) {
              const taintPath = [...matchedTaint.trace];
              taintPath.push({
                line: startLine,
                snippet: lines[startLine - 1].trim(),
                info: `Sink: Executed tainted data in JS execution sink (${sink.name})`
              });

              const reachability = hasExpressRoutes ? 1.0 : 0.6;
              const exposure = isPublicApi ? 1.0 : 0.7;
              const baseSeverity = sink.severity === 'critical' ? 9.0 : sink.severity === 'high' ? 7.5 : 5.0;
              const exploitabilityScore = Math.min(10, baseSeverity * reachability * exposure).toFixed(1);

              findings.push({
                id: generateFindingId('vuln', relativePath, startLine, sink.ruleId),
                file: relativePath,
                line: startLine,
                column: callee.startPosition.column,
                ruleId: sink.ruleId,
                severity: sink.severity,
                message: sink.message,
                codeSnippet: lines[startLine - 1].trim(),
                taintPath: taintPath,
                exploitability: {
                  score: parseFloat(exploitabilityScore),
                  level: exploitabilityScore >= 7.5 ? 'practically exploitable' : 'theoretical vulnerability',
                  reasons: [
                    hasExpressRoutes ? 'File contains active Express HTTP endpoints.' : 'File lacks HTTP route mapping context.',
                    `Tainted input directly reaches execution sink: ${sink.name}`
                  ]
                },
                nodeData: {
                  start: node.startIndex,
                  end: node.endIndex,
                  argName: matchedTaint.name
                }
              });
            }
          }
        }
      }
    }

    // LANGUAGE: PYTHON
    if (language === 'python') {
      // Assignments: username = request.args.get('name')
      if (type === 'assignment') {
        const left = node.child(0);
        const right = node.child(2);

        if (left && right) {
          const varName = left.text;
          const valCode = right.text;

          if (ruleEngine.isSource('python', valCode)) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: Flask query parameter/user input detected`
            };
            taintedVars.set(varName, [trace]);
          } else {
            // Trace propagation
            for (const [taintedName, trace] of taintedVars.entries()) {
              if (valCode.includes(taintedName)) {
                const nextTrace = {
                  line: startLine,
                  snippet: lines[startLine - 1].trim(),
                  info: `Taint propagated to Python variable '${varName}'`
                };
                taintedVars.set(varName, [...trace, nextTrace]);
                break;
              }
            }
          }
        }
      }

      // Calls: eval() or cursor.execute()
      if (type === 'call') {
        const callee = node.child(0);
        const argumentList = node.child(1);

        if (callee && argumentList) {
          const calleeText = callee.text;
          const argText = argumentList.text;

          let matchedTaint = null;
          for (const [taintedName, trace] of taintedVars.entries()) {
            if (argText.includes(taintedName)) {
              matchedTaint = { name: taintedName, trace };
              break;
            }
          }

          if (matchedTaint) {
            const sink = getPythonSinkDetails(calleeText);
            if (sink) {
              const taintPath = [...matchedTaint.trace];
              taintPath.push({
                line: startLine,
                snippet: lines[startLine - 1].trim(),
                info: `Sink: Executed tainted data in Python sink (${sink.name})`
              });

              findings.push({
                id: generateFindingId('python', relativePath, startLine, sink.ruleId),
                file: relativePath,
                line: startLine,
                column: callee.startPosition.column,
                ruleId: sink.ruleId,
                severity: sink.severity,
                message: sink.message,
                codeSnippet: lines[startLine - 1].trim(),
                taintPath: taintPath,
                exploitability: {
                  score: 8.5,
                  level: 'practically exploitable',
                  reasons: [
                    'File contains Flask web routing decorators.',
                    `Tainted input reaches Python sink: ${sink.name}`
                  ]
                },
                nodeData: {
                  start: node.startIndex,
                  end: node.endIndex,
                  argName: matchedTaint.name
                }
              });
            }
          }
        }
      }
    }

    // Traverse children
    for (let i = 0; i < node.childCount; i++) {
      walk(node.child(i));
    }
  }

  walk(tree.rootNode);
  return findings;
}

function getJsSinkDetails(calleeName) {
  const rule = ruleEngine.getSinkRule('javascript', calleeName);
  if (!rule) return null;
  return {
    ruleId: rule.ruleId,
    name: calleeName + '()',
    severity: rule.severity,
    message: rule.message
  };
}

function getPythonSinkDetails(calleeName) {
  const rule = ruleEngine.getSinkRule('python', calleeName);
  if (!rule) return null;
  return {
    ruleId: rule.ruleId,
    name: calleeName + '()',
    severity: rule.severity,
    message: rule.message
  };
}

module.exports = {
  analyzeWithTreeSitter
};
