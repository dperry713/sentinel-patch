const express = require('express');
const path = require('path');
const fs = require('fs');
const { scanProject } = require('./lib/scanner');
const { evaluatePolicy } = require('./lib/remediate/policy-engine');
const { applySemanticPatch } = require('./lib/remediate/rewriter');
const { verifyPatch, generatePatchCandidates } = require('./lib/remediate/verification-pipeline');
const GitManager = require('./lib/safety/git-manager');
const TimeTravelSnapshotter = require('./lib/safety/time-travel');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let cachedFindings = [];
let targetProject = path.join(__dirname, 'demo', 'advanced-vuln-project');

if (!fs.existsSync(targetProject)) {
  targetProject = __dirname;
}

// Active Telemetry Simulation State
let telemetryClients = [];
setInterval(() => {
  if (telemetryClients.length === 0) return;

  const attacks = [
    { type: 'SQL Injection Attempt', payload: "1' OR '1'='1", path: '/api/users/profile', source: '84.120.43.201', status: 'blocked', time: new Date().toLocaleTimeString() },
    { type: 'XSS Injection Attempt', payload: "<script>alert('XSS')</script>", path: '/api/feedback', source: '109.22.90.111', status: 'blocked', time: new Date().toLocaleTimeString() },
    { type: 'Directory Traversal Attempt', payload: '../../../../etc/passwd', path: '/api/download', source: '210.15.202.8', status: 'blocked', time: new Date().toLocaleTimeString() },
    { type: 'Normal API Traffic', payload: 'id=102&format=json', path: '/api/users/profile', source: '192.168.1.45', status: 'passed', time: new Date().toLocaleTimeString() }
  ];

  const randomEvent = attacks[Math.floor(Math.random() * attacks.length)];
  telemetryClients.forEach(client => {
    client.write(`data: ${JSON.stringify(randomEvent)}\n\n`);
  });
}, 4000);

// --- API Endpoints ---

// 1. Scan target project (async)
app.post('/api/scan', async (req, res) => {
  const customPath = req.body.path;
  if (customPath && fs.existsSync(customPath)) {
    targetProject = customPath;
  }
  
  const currentTimeTravel = new TimeTravelSnapshotter(targetProject);

  try {
    currentTimeTravel.createSnapshot('Pre-Scan Auto Snapshot');

    // Await async scan
    const findings = await scanProject(targetProject);
    cachedFindings = findings;

    const policyResult = evaluatePolicy(findings, targetProject);

    res.json({
      success: true,
      targetProject: targetProject.replace(/\\/g, '/'),
      stats: {
        total: findings.length,
        critical: findings.filter(f => f.severity === 'critical').length,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
      },
      policy: policyResult,
      findings: findings
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// 2. Fetch patch preview diff
app.post('/api/diff', (req, res) => {
  const { findingId } = req.body;
  const finding = cachedFindings.find(f => f.id === findingId);
  if (!finding) {
    return res.status(404).json({ success: false, error: 'Finding not found. Run a new scan.' });
  }

  const filePath = path.join(targetProject, finding.file);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ success: false, error: 'Target file not found: ' + finding.file });
  }

  const candidates = generatePatchCandidates(filePath, finding, targetProject);

  res.json({
    success: true,
    finding: finding,
    candidates: candidates
  });
});

// 3. Apply remediation
app.post('/api/remediate', async (req, res) => {
  const { findingId, candidateId } = req.body;
  const finding = cachedFindings.find(f => f.id === findingId);
  
  if (!finding) {
    return res.status(404).json({ success: false, error: 'Vulnerability finding not found.' });
  }

  const filePath = path.join(targetProject, finding.file);
  const currentGitManager = new GitManager(targetProject);

  try {
    const txId = currentGitManager.startTransaction([finding.file], [finding.id]);

    const patchResult = applySemanticPatch(filePath, finding, candidateId);
    if (!patchResult.success) {
      currentGitManager.rollbackTransaction(txId);
      return res.status(500).json({ success: false, error: 'Patch rewrite failed: ' + patchResult.error });
    }

    // Run verification pipeline
    const testResult = verifyPatch(targetProject, true);
    if (!testResult.passed) {
      currentGitManager.rollbackTransaction(txId);
      return res.json({
        success: false,
        verified: false,
        error: 'Patch rejected by verification pipeline.',
        logs: testResult.output // Passes detailed assertions/failures to client!
      });
    }

    const committedTx = currentGitManager.commitTransaction(txId, finding.ruleId);
    cachedFindings = cachedFindings.filter(f => f.id !== findingId);

    res.json({
      success: true,
      verified: true,
      transaction: committedTx,
      patchDetails: patchResult
    });

  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// 4. Retrieve topology map
app.get('/api/topology', (req, res) => {
  const currentPolicy = evaluatePolicy(cachedFindings, targetProject);
  
  const nodes = [];
  const edges = [];

  nodes.push({ id: 'project-root', label: path.basename(targetProject), type: 'project', severity: 'low' });

  currentPolicy.endpoints.forEach((ep) => {
    const epId = `ep-${ep.method}-${ep.path}`;
    nodes.push({
      id: epId,
      label: `${ep.method} ${ep.path}`,
      type: 'route',
      severity: ep.secured ? 'low' : 'medium'
    });
    const fileId = `file-${ep.file}`;
    edges.push({ source: epId, target: fileId });
  });

  const scannedFiles = [...new Set(cachedFindings.map(f => f.file))];
  scannedFiles.forEach((file) => {
    const fileId = `file-${file}`;
    nodes.push({ id: fileId, label: file, type: 'file', severity: 'low' });
    edges.push({ source: 'project-root', target: fileId });
  });

  cachedFindings.forEach((f) => {
    const vulnId = `vuln-${f.id}`;
    nodes.push({
      id: vulnId,
      label: `${f.ruleId} (Line ${f.line})`,
      type: 'vuln',
      severity: f.severity
    });
    const fileId = `file-${f.file}`;
    edges.push({ source: fileId, target: vulnId });

    if (f.ruleId === 'sql-injection') {
      const dbId = `db-sink-${f.id}`;
      nodes.push({ id: dbId, label: 'MySQL Target', type: 'database', severity: 'high' });
      edges.push({ source: vulnId, target: dbId });
    } else if (f.ruleId.startsWith('rce')) {
      const shId = `shell-sink-${f.id}`;
      nodes.push({ id: shId, label: 'OS Shell Sink', type: 'shell', severity: 'critical' });
      edges.push({ source: vulnId, target: shId });
    }
  });

  res.json({ success: true, nodes, edges });
});

// 5. Backups List
app.get('/api/backups', (req, res) => {
  const currentGitManager = new GitManager(targetProject);
  res.json({ success: true, transactions: currentGitManager.loadTransactions() });
});

// 6. Rollback
app.post('/api/rollback', (req, res) => {
  const { transactionId } = req.body;
  const currentGitManager = new GitManager(targetProject);

  try {
    const rolledTx = currentGitManager.rollbackTransaction(transactionId);
    res.json({ success: true, transaction: rolledTx });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// 7. SSE active telemetry
app.get('/api/telemetry', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');

  telemetryClients.push(res);

  req.on('close', () => {
    telemetryClients = telemetryClients.filter(c => c !== res);
  });
});

app.listen(PORT, () => {
  console.log(`SentinelPatch Control Plane running on http://localhost:${PORT}`);
});
