#!/usr/bin/env node

const path = require('path');
const fs = require('fs');
const { execSync } = require('child_process');
const { scanProject } = require('../lib/scanner');
const { evaluatePolicy } = require('../lib/remediate/policy-engine');
const { applySemanticPatch } = require('../lib/rewriters/rewriter');
const { verifyPatch } = require('../lib/remediate/verification-pipeline');
const GitManager = require('../lib/safety/git-manager');

const args = process.argv.slice(2);
const command = args[0];

const flags = {
  incremental: args.includes('--incremental'),
  failOnCritical: args.includes('--fail-on-critical'),
  autoPatch: args.includes('--auto-patch'),
  policyPath: null
};

const policyIdx = args.indexOf('--policy');
if (policyIdx !== -1 && args[policyIdx + 1]) {
  flags.policyPath = path.resolve(process.cwd(), args[policyIdx + 1]);
}

let targetPath = process.cwd();
let findingId = null;

const positionalArgs = args.filter(a => !a.startsWith('-') && a !== command);
if (command === 'patch' || command === 'rollback') {
  if (positionalArgs.length === 1) {
    findingId = positionalArgs[0];
    targetPath = process.cwd();
  } else if (positionalArgs.length >= 2) {
    targetPath = positionalArgs[0];
    findingId = positionalArgs[1];
  }
} else {
  if (positionalArgs.length >= 1) {
    targetPath = positionalArgs[0];
  }
}

const resolvedPath = path.resolve(targetPath);

if (!command || command === 'help' || command === '--help') {
  showHelp();
  process.exit(0);
}

// Execute commands asynchronously
(async () => {
  try {
    switch (command) {
      case 'scan':
        await runScan();
        break;
      case 'check':
        await runPolicyCheck();
        break;
      case 'patch':
        await runPatch();
        break;
      case 'rollback':
        await runRollback();
        break;
      default:
        console.error(`Unknown command: ${command}`);
        showHelp();
        process.exit(1);
    }
  } catch (err) {
    console.error('Fatal CLI Error:', err.message);
    process.exit(1);
  }
})();

function showHelp() {
  console.log(`
============================================================
SentinelPatch v2.5 - Context-Aware Security Orchestrator CLI
============================================================
Usage:
  sentinel <command> [target_path] [options]

Commands:
  scan       Run vulnerability and taint scans on project directory
  check      Check policy compliance on target project
  patch      Remediate a specific vulnerability
  rollback   Restore to a previous transaction state

Options:
  --incremental        Scan only modified/staged files in Git
  --fail-on-critical   Exit with status 1 if critical/high policy violations found
  --auto-patch         Automatically patch, verify, and commit issues in policy check
  --policy <file>      Use custom security policy json configuration
  `);
}

async function runScan() {
  console.log(`Scanning target: ${resolvedPath}...`);
  let filesToScan = null;

  if (flags.incremental) {
    try {
      const diffOutput = execSync('git diff --name-only HEAD', { cwd: resolvedPath, encoding: 'utf8' });
      filesToScan = diffOutput.split('\n').filter(Boolean).map(f => path.join(resolvedPath, f));
      console.log(`[Incremental Mode] Scanning changed files since last commit.`);
    } catch (e) {
      console.warn('Could not read Git changes. Falling back to full scan.');
    }
  }

  // Await async scan
  const allFindings = await scanProject(resolvedPath);
  let findings = allFindings;

  if (filesToScan) {
    findings = allFindings.filter((finding) => {
      const fullFindingPath = path.join(resolvedPath, finding.file);
      return filesToScan.includes(fullFindingPath) || finding.file === 'package.json';
    });
  }

  console.log(`\nScan complete. Found ${findings.length} issues.`);
  findings.forEach((f) => {
    console.log(`- [${f.severity.toUpperCase()}] ${f.file}:${f.line} -> ${f.message}`);
  });

  return findings;
}

async function runPolicyCheck() {
  const findings = await scanProject(resolvedPath);
  const policyResult = evaluatePolicy(findings, resolvedPath, flags.policyPath);

  console.log('\n--- POLICY COMPLIANCE REPORT ---');
  console.log(`Overall Security Score: ${policyResult.score}/10.0 (Min Required: ${policyResult.minRequiredScore})`);
  console.log(`Compliance Check: ${policyResult.passes ? 'PASSED (Green)' : 'FAILED (Red)'}`);

  if (policyResult.violations.length > 0) {
    console.log(`\nViolations:`);
    policyResult.violations.forEach((v) => {
      console.log(`  [${v.severity.toUpperCase()}] ${v.message}`);
    });
  }

  if (flags.autoPatch && !policyResult.passes) {
    console.log('\n[Autopilot] Starting auto-remediation pipeline...');
    const fixableFindings = findings.filter(f => !f.file.includes('package.json') || f.ruleId.startsWith('vuln-dep'));
    const gitManager = new GitManager(resolvedPath);

    for (const finding of fixableFindings) {
      console.log(`\n[Patching] Attempting fix for: ${finding.ruleId} in ${finding.file}...`);
      const fileFullPath = path.join(resolvedPath, finding.file);
      
      try {
        const txId = gitManager.startTransaction([finding.file], [finding.id]);
        const patchResult = applySemanticPatch(fileFullPath, finding);

        if (patchResult.success) {
          const testRes = verifyPatch(resolvedPath, true);
          if (testRes.passed) {
            gitManager.commitTransaction(txId, finding.ruleId);
            console.log(`[Success] Verified patch successfully applied & committed!`);
          } else {
            gitManager.rollbackTransaction(txId);
            console.warn(`[Rejected] Patch failed testing verifications. Rolled back.`);
          }
        }
      } catch (e) {
        console.error(`[Error] Failed auto-patch: ${e.message}`);
      }
    }

    const updatedFindings = await scanProject(resolvedPath);
    const updatedPolicy = evaluatePolicy(updatedFindings, resolvedPath, flags.policyPath);
    console.log('\n--- POST-REMEDIATION REPORT ---');
    console.log(`Updated Security Score: ${updatedPolicy.score}/10.0`);
    console.log(`New Compliance: ${updatedPolicy.passes ? 'PASSED' : 'FAILED'}`);
    
    if (flags.failOnCritical && !updatedPolicy.passes) {
      process.exit(1);
    }
    return;
  }

  if (flags.failOnCritical && !policyResult.passes) {
    process.exit(1);
  }
}

async function runPatch() {
  if (!findingId) {
    console.error('Error: Please provide a valid Finding ID.');
    process.exit(1);
  }

  const findings = await scanProject(resolvedPath);
  const finding = findings.find(f => f.id === findingId);
  if (!finding) {
    console.error(`Error: Could not locate finding with ID ${findingId}`);
    process.exit(1);
  }

  console.log(`Applying patch to ${finding.file}...`);
  const gitManager = new GitManager(resolvedPath);
  const fileFullPath = path.join(resolvedPath, finding.file);

  try {
    const txId = gitManager.startTransaction([finding.file], [finding.id]);
    const patchResult = applySemanticPatch(fileFullPath, finding);

    if (patchResult.success) {
      console.log('Running test verifications...');
      const testRes = verifyPatch(resolvedPath, true);
      if (testRes.passed) {
        gitManager.commitTransaction(txId, finding.ruleId);
        console.log('Patch verified and committed successfully.');
      } else {
        gitManager.rollbackTransaction(txId);
        console.error('Verification failed! Patch rolled back. Reason:\n' + testRes.output);
        process.exit(1);
      }
    } else {
      gitManager.rollbackTransaction(txId);
      console.error('Semantic rewrite failed: ' + patchResult.error);
      process.exit(1);
    }
  } catch (error) {
    console.error('Patch process encountered an error: ' + error.message);
    process.exit(1);
  }
}

async function runRollback() {
  const txId = findingId;
  if (!txId) {
    console.error('Error: Please specify the Transaction ID to rollback.');
    process.exit(1);
  }

  const gitManager = new GitManager(resolvedPath);
  try {
    console.log(`Rolling back transaction ${txId}...`);
    gitManager.rollbackTransaction(txId);
    console.log(`Successfully reverted transaction ${txId}. All files restored.`);
  } catch (error) {
    console.error('Rollback failed: ' + error.message);
    process.exit(1);
  }
}
