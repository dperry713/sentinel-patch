const path = require('path');
const fs = require('fs');
const { scanProject } = require('./lib/scanner');
const { evaluatePolicy } = require('./lib/remediate/policy-engine');

const targetProject = path.join(__dirname, 'demo', 'advanced-vuln-project');
console.log('--- SENTINELPATCH V4.0 MULTI-LANGUAGE TEST RUN ---');
console.log('Target Path:', targetProject);

(async () => {
  try {
    // 1. Run Multi-language Scan
    const findings = await scanProject(targetProject);
    console.log(`Scan completed. Found ${findings.length} findings.\n`);

    console.log('--- DETECTED LANGUAGE FINDINGS ---');
    
    // Group findings by file extension type
    const groups = { js: [], py: [], go: [] };
    findings.forEach((f) => {
      const ext = path.extname(f.file).toLowerCase();
      if (ext === '.js') groups.js.push(f);
      else if (ext === '.py') groups.py.push(f);
      else if (ext === '.go') groups.go.push(f);
    });

    // Log JS findings
    console.log(`\n[JavaScript Findings: ${groups.js.length}]`);
    groups.js.forEach(f => {
      console.log(`- [${f.severity.toUpperCase()}] ${f.file}:${f.line} [Rule: ${f.ruleId}] -> ${f.message.substring(0, 70)}...`);
    });

    // Log Python findings
    console.log(`\n[Python Findings: ${groups.py.length}]`);
    groups.py.forEach(f => {
      console.log(`- [${f.severity.toUpperCase()}] ${f.file}:${f.line} [Rule: ${f.ruleId}] -> ${f.message.substring(0, 70)}...`);
      if (f.taintPath) {
        console.log(`  Taint path: ${f.taintPath.map(t => `${t.line}: ${t.snippet}`).join(' -> ')}`);
      }
    });

    // Log Go findings
    console.log(`\n[Go Findings: ${groups.go.length}]`);
    groups.go.forEach(f => {
      console.log(`- [${f.severity.toUpperCase()}] ${f.file}:${f.line} [Rule: ${f.ruleId}] -> ${f.message.substring(0, 70)}...`);
      if (f.taintPath) {
        console.log(`  Taint path: ${f.taintPath.map(t => `${t.line}: ${t.snippet}`).join(' -> ')}`);
      }
    });

    // 2. Evaluate Policy
    const policyResult = evaluatePolicy(findings, targetProject);
    console.log('\n--- POLICY AUDIT ---');
    console.log(`Security Score: ${policyResult.score}/10.0`);
    console.log(`Compliance Status: ${policyResult.passes ? 'PASSED' : 'FAILED'}`);
    console.log(`Violations Count: ${policyResult.violations.length}`);

  } catch (err) {
    console.error('Test run failed with error:', err);
  }
})();
