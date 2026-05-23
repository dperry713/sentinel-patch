const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

function verifyPythonSyntax(projectRoot) {
  const errors = [];
  
  function traverse(dir) {
    let list;
    try {
      list = fs.readdirSync(dir);
    } catch (e) {
      return;
    }
    list.forEach((file) => {
      const fullPath = path.join(dir, file);
      let stat;
      try {
        stat = fs.statSync(fullPath);
      } catch (err) {
        return;
      }
      
      if (stat.isDirectory()) {
        if (file === 'node_modules' || file === '.git' || file === '.sentinel' || file === 'dist' || file === 'build') {
          return;
        }
        traverse(fullPath);
      } else if (stat.isFile() && file.endsWith('.py')) {
        try {
          execSync(`python -m py_compile "${fullPath}"`, { stdio: 'ignore' });
        } catch (e) {
          errors.push(`Python Syntax Error in ${path.relative(projectRoot, fullPath)}`);
        }
      }
    });
  }
  
  try {
    traverse(projectRoot);
  } catch (e) {}
  
  return errors;
}

function verifyPatch(projectRoot, runTests = true) {
  if (!runTests) return { passed: true, output: 'Test execution bypassed.' };

  // 1. Verify Python syntax across workspace
  const pyErrors = verifyPythonSyntax(projectRoot);
  if (pyErrors.length > 0) {
    return {
      passed: false,
      output: pyErrors.join('\n')
    };
  }

  const packageJsonPath = path.join(projectRoot, 'package.json');
  if (!fs.existsSync(packageJsonPath)) {
    return { passed: true, output: 'No package.json. Skipping automated verification.' };
  }

  try {
    const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
    if (!pkg.scripts || !pkg.scripts.test || pkg.scripts.test.includes('no test specified')) {
      return { passed: true, output: 'No test suite configured.' };
    }

    const testOutput = execSync('npm test', {
      cwd: projectRoot,
      encoding: 'utf8',
      stdio: 'pipe',
      timeout: 10000
    });

    const coverageMatch = testOutput.match(/Statements\s*:\s*([\d\.]+)%/i) || 
                          testOutput.match(/All files\s*\|\s*([\d\.]+)%/i);
    
    let coverage = null;
    if (coverageMatch) {
      coverage = parseFloat(coverageMatch[1]);
    }

    return {
      passed: true,
      output: testOutput,
      coverage: coverage
    };
  } catch (error) {
    const rawOutput = error.stdout || error.stderr || error.message;
    let parsedFailure = 'Test execution failed.';
    
    const assertMatch = rawOutput.match(/AssertionError\s*\[\w+\]:\s*([^\n\r]+)/i);
    if (assertMatch) {
      parsedFailure = `Test Assertion Failed: ${assertMatch[1]}`;
    } else {
      const lines = rawOutput.split('\n').filter(Boolean);
      const errorLines = lines.filter(l => l.toLowerCase().includes('error') || l.toLowerCase().includes('fail'));
      if (errorLines.length > 0) {
        parsedFailure = errorLines.slice(0, 2).map(l => l.trim()).join(' | ');
      }
    }

    const stackTraceMatch = rawOutput.match(/at\s+([^\n\r]+)/i);
    if (stackTraceMatch) {
      parsedFailure += ` (Trace: ${stackTraceMatch[1].trim()})`;
    }

    return {
      passed: false,
      output: parsedFailure,
      rawOutput: rawOutput
    };
  }
}

function generatePatchCandidates(filePath, finding, projectRoot) {
  const candidates = [];

  if (finding.ruleId === 'sql-injection') {
    candidates.push({
      id: 'candidate-1',
      name: 'AST-Based Parameterization',
      description: 'Transform code structure to pass user parameters in query array bindings (Recommended). Safe from SQL injections.',
      riskRating: 'Low',
      performanceDelta: '+0.1ms overhead',
      score: 9.8
    });

    candidates.push({
      id: 'candidate-2',
      name: 'SQL Variable Escaping',
      description: 'Wraps target parameter variable reference in mysql.escape() or db.escape() call. Sanitizes query strings.',
      riskRating: 'Medium',
      performanceDelta: '+0.5ms overhead',
      score: 8.0
    });
  } else if (finding.ruleId === 'xss-innerhtml') {
    candidates.push({
      id: 'candidate-1',
      name: 'Replace with textContent',
      description: 'Safely write literal text strings to DOM nodes, bypassing HTML rendering elements. Complete XSS immunity (Recommended).',
      riskRating: 'Low',
      performanceDelta: '0ms overhead',
      score: 9.5
    });

    candidates.push({
      id: 'candidate-2',
      name: 'DOMPurify HTML Sanitizer',
      description: 'Maintains innerHTML writes but wraps content in DOMPurify.sanitize(). Safe from script injections while permitting structure.',
      riskRating: 'Low',
      performanceDelta: '+2.0ms parsing latency',
      score: 9.0
    });
  } else if (finding.ruleId === 'path-traversal') {
    candidates.push({
      id: 'candidate-1',
      name: 'path.basename wrapping',
      description: 'Wraps user variable inside path.basename(val) to strip directory separators (e.g. "../"). Safends LFI injections (Recommended).',
      riskRating: 'Low',
      performanceDelta: '+0.05ms overhead',
      score: 9.5
    });
  } else {
    candidates.push({
      id: 'candidate-1',
      name: 'Auto-Remediate Transform',
      description: 'Semantic AST transformer designed to resolve syntax code vulnerabilities.',
      riskRating: 'Low',
      performanceDelta: '0ms overhead',
      score: 8.5
    });
  }

  if (finding.ruleId === 'rce-eval' || finding.ruleId === 'rce-exec') {
    candidates.push({
      id: 'candidate-3',
      name: 'Try-Catch Wrapper Block',
      description: 'Wraps execution script inside a try-catch error boundary. Defends process execution crashes, does not resolve vulnerability.',
      riskRating: 'High',
      performanceDelta: '0ms overhead',
      score: 4.0
    });
  }

  return candidates;
}

module.exports = {
  verifyPatch,
  generatePatchCandidates
};
