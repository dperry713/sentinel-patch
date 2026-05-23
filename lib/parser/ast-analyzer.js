const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const walk = require('acorn-walk');
const { v4: uuidv4 } = require('uuid');

/**
 * Parses file contents into an AST and walks it to find taint flows from sources to sinks.
 * Handles syntax errors gracefully and reports them.
 */
function analyzeFile(filePath, projectRoot = '') {
  const relativePath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const lines = code.split('\n');
  const findings = [];

  let ast;
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'module' });
  } catch (err) {
    try {
      ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true, sourceType: 'script' });
    } catch (parseErr) {
      return [{
        id: `syntax-${uuidv4().substring(0, 8)}`,
        file: relativePath,
        line: parseErr.loc ? parseErr.loc.line : 1,
        column: parseErr.loc ? parseErr.loc.column : 1,
        ruleId: 'syntax-parsing-error',
        severity: 'low',
        message: `Syntax Warning: Failed to parse JS AST: ${parseErr.message}. Context-aware scan was bypassed.`,
        codeSnippet: lines[(parseErr.loc ? parseErr.loc.line - 1 : 0)] || 'N/A',
        exploitability: {
          score: 2.0,
          level: 'theoretical vulnerability',
          reasons: ['File contains invalid JS/TS syntax structures that block standard compilers.']
        }
      }];
    }
  }

  const taintedVars = new Map();
  let hasExpressRoutes = false;
  let isPublicApi = false;

  // First pass: scan for route definitions and exposure surface
  walk.simple(ast, {
    CallExpression(node) {
      if (node.callee && node.callee.type === 'MemberExpression') {
        const obj = node.callee.object.name;
        const prop = node.callee.property.name;
        if ((obj === 'app' || obj === 'router') && ['get', 'post', 'put', 'delete', 'use'].includes(prop)) {
          hasExpressRoutes = true;
          if (node.arguments.length > 0 && node.arguments[0].type === 'Literal') {
            const urlPath = node.arguments[0].value;
            if (urlPath.startsWith('/api') || urlPath.startsWith('/public') || urlPath === '/') {
              isPublicApi = true;
            }
          }
        }
      }
    }
  });

  // Second pass: trace taint propagation
  walk.ancestor(ast, {
    VariableDeclarator(node, ancestors) {
      if (!node.init) return;
      const varName = node.id.name;
      const sourceTaint = getSourceTaint(node.init);

      if (sourceTaint) {
        const trace = {
          line: node.id.loc.start.line,
          snippet: lines[node.id.loc.start.line - 1].trim(),
          info: `Source: User input detected via ${sourceTaint.name}`
        };
        taintedVars.set(varName, [trace]);
      } else {
        const dependencyTaints = findTaintedDependencies(node.init, taintedVars);
        if (dependencyTaints.length > 0) {
          const trace = {
            line: node.id.loc.start.line,
            snippet: lines[node.id.loc.start.line - 1].trim(),
            info: `Taint propagated to variable '${varName}'`
          };
          const combinedTrace = [...dependencyTaints[0].trace, trace];
          taintedVars.set(varName, combinedTrace);
        }
      }
    },

    AssignmentExpression(node, ancestors) {
      if (node.left.type !== 'Identifier') return;
      const varName = node.left.name;
      const sourceTaint = getSourceTaint(node.right);

      if (sourceTaint) {
        const trace = {
          line: node.left.loc.start.line,
          snippet: lines[node.left.loc.start.line - 1].trim(),
          info: `Source: User input assigned to '${varName}'`
        };
        taintedVars.set(varName, [trace]);
      } else {
        const dependencyTaints = findTaintedDependencies(node.right, taintedVars);
        if (dependencyTaints.length > 0) {
          const trace = {
            line: node.left.loc.start.line,
            snippet: lines[node.left.loc.start.line - 1].trim(),
            info: `Taint re-assigned/propagated to '${varName}'`
          };
          const combinedTrace = [...dependencyTaints[0].trace, trace];
          taintedVars.set(varName, combinedTrace);
        }
      }
    },

    CallExpression(node, ancestors) {
      const sink = getSinkDetails(node);
      if (!sink) return;

      for (let i = 0; i < node.arguments.length; i++) {
        const arg = node.arguments[i];
        const taintedDeps = findTaintedDependencies(arg, taintedVars);

        if (taintedDeps.length > 0) {
          const matchedVar = taintedDeps[0].name;
          const taintPath = [...taintedDeps[0].trace];

          const sinkLine = node.loc.start.line;
          const sinkSnippet = lines[sinkLine - 1].trim();
          taintPath.push({
            line: sinkLine,
            snippet: sinkSnippet,
            info: `Sink: Executed tainted data in vulnerability sink (${sink.name})`
          });

          const reachability = hasExpressRoutes ? 1.0 : 0.6;
          const exposure = isPublicApi ? 1.0 : 0.7;
          const baseSeverity = sink.severity === 'critical' ? 9.0 : sink.severity === 'high' ? 7.5 : 5.0;
          const exploitabilityScore = Math.min(10, baseSeverity * reachability * exposure).toFixed(1);

          const level = exploitabilityScore >= 7.5 ? 'practically exploitable' : 'theoretical vulnerability';
          const reasons = [];
          if (hasExpressRoutes) reasons.push('File contains active Express HTTP endpoints.');
          if (isPublicApi) reasons.push('Vulnerability exposes through public APIs.');
          reasons.push(`Tainted input directly reaches execution sink: ${sink.name}`);

          findings.push({
            id: `vuln-${uuidv4().substring(0, 8)}`,
            file: relativePath,
            line: sinkLine,
            column: node.loc.start.column,
            ruleId: sink.ruleId,
            severity: sink.severity,
            message: sink.message,
            codeSnippet: sinkSnippet,
            taintPath: taintPath,
            exploitability: {
              score: parseFloat(exploitabilityScore),
              level: level,
              reasons: reasons
            },
            nodeData: {
              start: node.start,
              end: node.end,
              argIndex: i,
              argName: matchedVar
            }
          });
          break;
        }
      }
    }
  });

  // Static innerHTML check
  walk.simple(ast, {
    AssignmentExpression(node) {
      if (node.left.type === 'MemberExpression' && node.left.property.name === 'innerHTML') {
        const line = node.left.loc.start.line;
        if (!findings.some(f => f.file === relativePath && f.line === line)) {
          findings.push({
            id: `vuln-${uuidv4().substring(0, 8)}`,
            file: relativePath,
            line: line,
            column: node.left.loc.start.column,
            ruleId: 'xss-innerhtml',
            severity: 'high',
            message: 'Direct DOM write via innerHTML could lead to Cross-Site Scripting (XSS).',
            codeSnippet: lines[line - 1].trim(),
            taintPath: [{
              line: line,
              snippet: lines[line - 1].trim(),
              info: 'Static assignment to innerHTML detected.'
            }],
            exploitability: {
              score: 6.0,
              level: 'theoretical vulnerability',
              reasons: ['Static assignment to innerHTML. Taint trace was not dynamically verified.']
            },
            nodeData: {
              start: node.start,
              end: node.end
            }
          });
        }
      }
    }
  });

  return findings;
}

function getSourceTaint(node) {
  if (node.type === 'MemberExpression') {
    const objText = getObjectText(node);
    if (objText.startsWith('req.query') || objText.startsWith('req.body') || objText.startsWith('req.params') || objText.startsWith('process.argv')) {
      return { name: objText };
    }
  }
  return null;
}

function getObjectText(node) {
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = getObjectText(node.object);
    const prop = node.property.name || node.property.value;
    return `${obj}.${prop}`;
  }
  return '';
}

function findTaintedDependencies(node, taintedVars) {
  const dependencies = [];
  function traverse(currentNode) {
    if (!currentNode) return;
    if (currentNode.type === 'Identifier') {
      if (taintedVars.has(currentNode.name)) {
        dependencies.push({
          name: currentNode.name,
          trace: taintedVars.get(currentNode.name)
        });
      }
    }
    for (const key in currentNode) {
      const child = currentNode[key];
      if (child && typeof child === 'object') {
        if (Array.isArray(child)) {
          child.forEach(traverse);
        } else {
          traverse(child);
        }
      }
    }
  }
  traverse(node);
  return dependencies;
}

function getSinkDetails(node) {
  let name = '';
  if (node.callee.type === 'Identifier') {
    name = node.callee.name;
  } else if (node.callee.type === 'MemberExpression') {
    name = getObjectText(node.callee);
  }

  const sinks = {
    'eval': {
      ruleId: 'rce-eval',
      name: 'eval()',
      severity: 'critical',
      message: 'Execution of code via eval() is critical and can lead to Remote Code Execution (RCE).'
    },
    'child_process.exec': {
      ruleId: 'rce-exec',
      name: 'child_process.exec()',
      severity: 'critical',
      message: 'Command execution via child_process.exec() is highly vulnerable to command injection.'
    },
    'exec': {
      ruleId: 'rce-exec',
      name: 'exec()',
      severity: 'critical',
      message: 'Command execution via exec() is highly vulnerable to command injection.'
    },
    'db.query': {
      ruleId: 'sql-injection',
      name: 'db.query()',
      severity: 'critical',
      message: 'Database query containing dynamic inputs is vulnerable to SQL Injection.'
    },
    'connection.query': {
      ruleId: 'sql-injection',
      name: 'db.query()',
      severity: 'critical',
      message: 'Database query containing dynamic inputs is vulnerable to SQL Injection.'
    },
    // Expanded local path traversal / Arbitrary file access sinks
    'fs.readFile': {
      ruleId: 'path-traversal',
      name: 'fs.readFile()',
      severity: 'high',
      message: 'Unsanitized user input reaches filesystem API call, exposing the application to Path Traversal (LFI) risks.'
    },
    'fs.readFileSync': {
      ruleId: 'path-traversal',
      name: 'fs.readFileSync()',
      severity: 'high',
      message: 'Unsanitized user input reaches filesystem API call, exposing the application to Path Traversal (LFI) risks.'
    },
    'fs.createReadStream': {
      ruleId: 'path-traversal',
      name: 'fs.createReadStream()',
      severity: 'high',
      message: 'Unsanitized user input reaches filesystem API call, exposing the application to Path Traversal (LFI) risks.'
    },
    'fs.writeFile': {
      ruleId: 'path-traversal',
      name: 'fs.writeFile()',
      severity: 'high',
      message: 'Unsanitized input reaches filesystem write API, exposing application to Arbitrary File Write vulnerability.'
    },
    'fs.writeFileSync': {
      ruleId: 'path-traversal',
      name: 'fs.writeFileSync()',
      severity: 'high',
      message: 'Unsanitized input reaches filesystem write API, exposing application to Arbitrary File Write vulnerability.'
    }
  };

  return sinks[name] || null;
}

module.exports = {
  analyzeFile
};
