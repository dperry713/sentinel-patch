const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

/**
 * Tree-sitter Python Taint Analyzer Walk
 */
function scanFile(filePath, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  try {
    const Parser = require('tree-sitter');
    const Python = require('tree-sitter-python');
    const parser = new Parser();
    parser.setLanguage(Python);

    const tree = parser.parse(code);
    const taintedVars = new Map(); // varName -> trace path array

    function walkNode(node) {
      if (node.type === 'assignment') {
        const left = node.child(0);
        const right = node.child(2);
        
        if (left && right) {
          const varName = left.text;
          const valCode = code.substring(right.startIndex, right.endIndex);
          const startLine = left.startPosition.row + 1;

          if (valCode.includes('request.args') || valCode.includes('request.form') || valCode.includes('sys.argv')) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: Flask query parameter/user input detected`
            };
            taintedVars.set(varName, [trace]);
          } else {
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

      if (node.type === 'call') {
        const callee = node.child(0);
        const argumentList = node.child(1);

        if (callee && argumentList) {
          const calleeName = callee.text;
          const argText = argumentList.text;
          const startLine = callee.startPosition.row + 1;

          let matchedTaint = null;
          for (const [taintedName, trace] of taintedVars.entries()) {
            if (argText.includes(taintedName)) {
              matchedTaint = { name: taintedName, trace };
              break;
            }
          }

          if (matchedTaint) {
            const sink = getPythonSinkDetails(calleeName);
            if (sink) {
              const taintPath = [...matchedTaint.trace];
              taintPath.push({
                line: startLine,
                snippet: lines[startLine - 1].trim(),
                info: `Sink: Executed tainted data in Python sink (${sink.name})`
              });

              findings.push({
                id: `python-${uuidv4().substring(0, 8)}`,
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
                    'File contains dynamic web parameter access.',
                    `Tainted input reaches Python sink: ${sink.name}`
                  ]
                },
                nodeData: {
                  start: callee.startIndex,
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

function getPythonSinkDetails(calleeName) {
  const sinks = {
    'eval': {
      ruleId: 'rce-eval',
      name: 'eval()',
      severity: 'critical',
      message: 'Python eval() call executes arbitrary code, causing Remote Code Execution (RCE).'
    },
    'exec': {
      ruleId: 'rce-eval',
      name: 'exec()',
      severity: 'critical',
      message: 'Python exec() call executes arbitrary code scripts, causing Remote Code Execution (RCE).'
    },
    'os.system': {
      ruleId: 'rce-exec',
      name: 'os.system()',
      severity: 'critical',
      message: 'Shell command execution via os.system() is vulnerable to command injection.'
    },
    'subprocess.Popen': {
      ruleId: 'rce-exec',
      name: 'subprocess.Popen()',
      severity: 'critical',
      message: 'Subprocess execution containing dynamic input vectors can trigger OS Command Injection.'
    },
    'open': {
      ruleId: 'path-traversal',
      name: 'open()',
      severity: 'high',
      message: 'Unsanitized input reaches Python file open(), exposing server to Path Traversal (LFI) risks.'
    },
    // SQL Injection Sinks in Python
    'cursor.execute': {
      ruleId: 'sql-injection',
      name: 'cursor.execute()',
      severity: 'critical',
      message: 'Python SQL Injection. Dynamic formatted string in database cursor execution.'
    },
    'execute': {
      ruleId: 'sql-injection',
      name: 'execute()',
      severity: 'critical',
      message: 'Python SQL Injection. Dynamic formatted string in database execution.'
    },
    // Flask XSS template string rendering
    'render_template_string': {
      ruleId: 'xss-flask-template',
      name: 'render_template_string()',
      severity: 'high',
      message: 'Dynamic user parameters passed directly to Flask template string rendering. Exposes endpoint to Server-Side Template Injection (SSTI) / XSS.'
    }
  };
  return sinks[calleeName] || null;
}

/**
 * Fallback Regex AST line scan for Python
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

    const assignMatch = trimmed.match(/(\w+)\s*=\s*(?:request\.args\.get|request\.form|sys\.argv)/);
    if (assignMatch) {
      const varName = assignMatch[1];
      taintedVars.set(varName, [{
        line: lineNum,
        snippet: trimmed,
        info: 'Source: Flask query parameter/user input detected (Fallback Scan)'
      }]);
    }

    for (const [taintedName, trace] of taintedVars.entries()) {
      const reassignMatch = trimmed.match(new RegExp(`(\\w+)\\s*=\\s*.*${taintedName}`));
      if (reassignMatch && reassignMatch[1] !== taintedName) {
        const nextVar = reassignMatch[1];
        taintedVars.set(nextVar, [...trace, {
          line: lineNum,
          snippet: trimmed,
          info: `Taint propagated to Python variable '${nextVar}'`
        }]);
      }
    }

    for (const [taintedName, trace] of taintedVars.entries()) {
      const evalMatch = trimmed.match(new RegExp(`\\b(eval|exec|os\\.system|open|execute|cursor\\.execute|render_template_string)\\s*\\(.*${taintedName}`));
      if (evalMatch) {
        const calleeName = evalMatch[1];
        const sink = getPythonSinkDetails(calleeName);
        if (sink) {
          const taintPath = [...trace, {
            line: lineNum,
            snippet: trimmed,
            info: `Sink: Executed tainted data in Python sink (${sink.name})`
          }];

          findings.push({
            id: `python-${uuidv4().substring(0, 8)}`,
            file: relativePath,
            line: lineNum,
            column: line.indexOf(calleeName),
            ruleId: sink.ruleId,
            severity: sink.severity,
            message: sink.message,
            codeSnippet: trimmed,
            taintPath: taintPath,
            exploitability: {
              score: 8.0,
              level: 'practically exploitable',
              reasons: ['Tainted input reaches Python sink (Fallback Scan).']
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
