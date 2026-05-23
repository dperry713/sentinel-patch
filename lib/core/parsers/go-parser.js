const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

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
      // 1. Assignment node: x := r.URL.Query().Get("id")
      // In Go Tree-sitter, assignments are represented by short_var_declaration or assignment_statement
      if (node.type === 'short_var_declaration' || node.type === 'assignment_statement') {
        const left = node.child(0);
        const right = node.child(2);

        if (left && right) {
          const varName = left.text.trim();
          const valCode = code.substring(right.startIndex, right.endIndex);
          const startLine = left.startPosition.row + 1;

          if (valCode.includes('URL.Query') || valCode.includes('FormValue') || valCode.includes('os.Args')) {
            const trace = {
              line: startLine,
              snippet: lines[startLine - 1].trim(),
              info: `Source: Go HTTP query/form parameter input detected`
            };
            taintedVars.set(varName, [trace]);
          } else {
            // Check propagation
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

      // 2. Call node: db.Query() or exec.Command()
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
                id: `go-${uuidv4().substring(0, 8)}`,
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
  const sinks = {
    'db.Query': {
      ruleId: 'sql-injection',
      name: 'db.Query()',
      severity: 'critical',
      message: 'Go SQL Injection. Dynamic formatted string in database query execution.'
    },
    'db.QueryRow': {
      ruleId: 'sql-injection',
      name: 'db.QueryRow()',
      severity: 'critical',
      message: 'Go SQL Injection. Dynamic formatted string in database query execution.'
    },
    'exec.Command': {
      ruleId: 'rce-exec',
      name: 'exec.Command()',
      severity: 'critical',
      message: 'OS Command execution via Go exec.Command() is vulnerable to command injection.'
    },
    'os.Open': {
      ruleId: 'path-traversal',
      name: 'os.Open()',
      severity: 'high',
      message: 'Unsanitized input reaches Go os.Open(), exposing application to Path Traversal (LFI).'
    }
  };
  return sinks[functionName] || null;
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

    // Short variable declaration check (e.g. id := URL.Query().Get("id"))
    const assignMatch = trimmed.match(/(\w+)\s*:=\s*.*(?:URL\.Query\(\)\.Get|FormValue|Args)/);
    if (assignMatch) {
      const varName = assignMatch[1];
      taintedVars.set(varName, [{
        line: lineNum,
        snippet: trimmed,
        info: 'Source: Go HTTP query/form parameter input detected (Fallback Scan)'
      }]);
    }

    // Trace re-assignments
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

    // Sink trigger check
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
            id: `go-${uuidv4().substring(0, 8)}`,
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
