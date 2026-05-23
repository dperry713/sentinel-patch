const path = require('path');
const fs = require('fs');
const { scanProject } = require('./lib/scanner');
const { applySemanticPatch } = require('./lib/remediate/rewriter');
const { evaluatePolicy } = require('./lib/remediate/policy-engine');
const GitManager = require('./lib/safety/git-manager');

const targetProject = path.join(__dirname, 'demo', 'advanced-vuln-project');
console.log('--- SENTINELPATCH V2.5 INTEGRATION OFFLINE TEST RUN ---');
console.log('Target Path:', targetProject);

(async () => {
  try {
    // 1. Run Scan (Awaited)
    const findings = await scanProject(targetProject);
    console.log(`Scan completed. Found ${findings.length} findings.`);

    findings.forEach((f) => {
      console.log(`- [${f.severity.toUpperCase()}] ${f.file}:${f.line} [Rule: ${f.ruleId}]`);
      console.log(`  Message: ${f.message.replace(/\n/g, ' ')}`);
      if (f.exploitability) {
        console.log(`  Exploit Score: ${f.exploitability.score} (${f.exploitability.level})`);
      }
    });

    // 2. Evaluate Policy
    const policyResult = evaluatePolicy(findings, targetProject);
    console.log('\n--- POLICY AUDIT ---');
    console.log(`Security Score: ${policyResult.score}/10.0`);
    console.log(`Compliance Status: ${policyResult.passes ? 'PASSED' : 'FAILED'}`);
    console.log(`Violations Count: ${policyResult.violations.length}`);

    // 3. Test multi-strategy SQLi patching
    const sqlFinding = findings.find(f => f.ruleId === 'sql-injection');
    if (sqlFinding) {
      console.log('\n--- TESTING STRATEGY 1: PARAMETERIZATION ---');
      const gitManager = new GitManager(targetProject);
      const fileFullPath = path.join(targetProject, sqlFinding.file);
      const original = fs.readFileSync(fileFullPath, 'utf8');

      // Start transaction
      const txId1 = gitManager.startTransaction([sqlFinding.file], [sqlFinding.id]);
      
      // Apply parameterization
      const res1 = applySemanticPatch(fileFullPath, sqlFinding, 'candidate-1');
      if (res1.success) {
        console.log('✔ Candidate 1 (Parameterization) Patched Line:', res1.patched.trim());
      }
      gitManager.rollbackTransaction(txId1);
      
      console.log('\n--- TESTING STRATEGY 2: ESCAPING ---');
      const txId2 = gitManager.startTransaction([sqlFinding.file], [sqlFinding.id]);
      const res2 = applySemanticPatch(fileFullPath, sqlFinding, 'candidate-2');
      if (res2.success) {
        console.log('✔ Candidate 2 (Escaping) Patched Line:', res2.patched.trim());
      }
      gitManager.rollbackTransaction(txId2);
      
      // Restore files
      fs.writeFileSync(fileFullPath, original, 'utf8');
      console.log('\n✔ Testing complete. All structures restored.');
    }

    // 4. Test Syntax Error Graceful Handling
    console.log('\n--- TESTING SYNTAX ERROR HANDLING ---');
    const badFilePath = path.join(targetProject, 'malformed.js');
    fs.writeFileSync(badFilePath, 'const bad = {; // Malformed JS', 'utf8');
    
    const badScan = await scanProject(targetProject);
    const syntaxWarning = badScan.find(f => f.ruleId === 'syntax-parsing-error');
    if (syntaxWarning) {
      console.log('✔ Gracefully caught syntax parsing error:');
      console.log(`  File: ${syntaxWarning.file}`);
      console.log(`  Message: ${syntaxWarning.message}`);
    } else {
      console.error('❌ Failed to flag syntax parsing error.');
    }
    
    // Cleanup bad file
    if (fs.existsSync(badFilePath)) fs.unlinkSync(badFilePath);

  } catch (err) {
    console.error('Test run failed with error:', err);
  }
})();
