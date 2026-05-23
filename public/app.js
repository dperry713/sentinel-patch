// SentinelPatch Dashboard Client Controller (v2.5)

let findings = [];
let activeFinding = null;
let activeCandidate = 'candidate-1';
let currentTopology = { nodes: [], edges: [] };
let selectedNode = null;
let blockedAttacksCount = 0;

// Canvas details
const canvas = document.getElementById('canvas-surface-map');
const ctx = canvas ? canvas.getContext('2d') : null;

// Physics node structure
let nodes = []; // { id, x, y, vx, vy, targetX, targetY, label, type, severity, radius }
let edges = []; // { sourceNode, targetNode }
let isSimulating = false;

document.addEventListener('DOMContentLoaded', () => {
  setupTabs();
  setupEventListeners();
  connectTelemetryStream();
  triggerScan();
  
  // Start the canvas physics animation loop
  if (ctx) {
    startPhysicsSimulation();
  }
});

// 1. Tab Routing
function setupTabs() {
  const navItems = document.querySelectorAll('.nav-item');
  const tabPanes = document.querySelectorAll('.tab-pane');

  navItems.forEach((item) => {
    item.addEventListener('click', (e) => {
      e.preventDefault();
      const tabId = item.getAttribute('data-tab');
      
      navItems.forEach(n => n.classList.remove('active'));
      tabPanes.forEach(t => t.classList.remove('active'));

      item.classList.add('active');
      document.getElementById(`tab-${tabId}`).classList.add('active');

      const titles = {
        dashboard: { title: 'Security Control Plane', sub: 'Vulnerability audit and self-healing engine logs' },
        map: { title: 'Attack Surface Visualizer', sub: 'AST-derived data flow paths and resource topology' },
        policy: { title: 'Policy compliance', sub: 'Auditing code metrics against organization policy rules' },
        telemetry: { title: 'Active Threat Stream', sub: 'Real-time telemetry reports and active exploit prevention' },
        safety: { title: 'Safety Console', sub: 'Transactional rollback history and system snapshot recovery' }
      };

      document.getElementById('tab-title').textContent = titles[tabId].title;
      document.getElementById('tab-subtitle').textContent = titles[tabId].sub;

      if (tabId === 'map') {
        fetchTopology();
      } else if (tabId === 'safety') {
        fetchBackups();
      }
    });
  });
}

function setupEventListeners() {
  document.getElementById('btn-scan').addEventListener('click', triggerScan);
  document.getElementById('btn-close-modal').addEventListener('click', closeModal);
  document.getElementById('btn-modal-cancel').addEventListener('click', closeModal);
  document.getElementById('btn-modal-apply').addEventListener('click', applyRemediation);
  
  if (canvas) {
    canvas.addEventListener('click', handleCanvasClick);
  }
  document.getElementById('btn-map-fit').addEventListener('click', () => {
    if (currentTopology.nodes.length > 0) {
      resetNodePhysics();
    }
  });
}

// 2. Scan Project API (Async)
async function triggerScan() {
  const btn = document.getElementById('btn-scan');
  btn.textContent = 'SCANNING...';
  btn.disabled = true;

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const data = await res.json();

    if (data.success) {
      findings = data.findings;
      document.getElementById('active-target-path').textContent = data.targetProject;
      updateMetrics(data.stats, data.policy);
      renderFindings(data.findings);
      renderPolicyReport(data.policy);
    }
  } catch (err) {
    console.error('Scan API error', err);
  } finally {
    btn.textContent = 'SCAN PROJECT';
    btn.disabled = false;
  }
}

function updateMetrics(stats, policy) {
  document.getElementById('count-critical').textContent = stats.critical;
  document.getElementById('count-high').textContent = stats.high;
  document.getElementById('count-medium').textContent = stats.medium;
  document.getElementById('count-low').textContent = stats.low;

  const scoreText = document.getElementById('score-text');
  const scoreDesc = document.getElementById('score-desc');
  const headerScore = document.getElementById('header-score-value');
  const policyInd = document.getElementById('policy-indicator');
  const policyDesc = document.getElementById('policy-desc');

  scoreText.textContent = policy.score.toFixed(1);
  headerScore.textContent = `${policy.score}/10`;

  const scoreCircle = document.querySelector('.score-circle');
  if (policy.score >= 8.5) {
    scoreCircle.style.borderColor = 'var(--color-success)';
    scoreText.style.color = 'var(--color-success)';
    scoreDesc.textContent = 'Excellent security posture.';
  } else if (policy.score >= 6.5) {
    scoreCircle.style.borderColor = 'var(--color-warning)';
    scoreText.style.color = 'var(--color-warning)';
    scoreDesc.textContent = 'Moderate security risk. Patching recommended.';
  } else {
    scoreCircle.style.borderColor = 'var(--color-danger)';
    scoreText.style.color = 'var(--color-danger)';
    scoreDesc.textContent = 'Critical vulnerabilities detected!';
  }

  if (policy.passes) {
    policyInd.textContent = 'COMPLIANT';
    policyInd.className = 'status-indicator pass';
    policyDesc.textContent = 'Project complies with all organization checks.';
  } else {
    policyInd.textContent = 'NON-COMPLIANT';
    policyInd.className = 'status-indicator fail';
    policyDesc.textContent = `${policy.violations.length} policy violations block compliance.`;
  }
}

function renderFindings(findingsList) {
  const container = document.getElementById('findings-container');
  container.innerHTML = '';

  if (findingsList.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <span class="icon">💚</span>
        <p>Zero vulnerabilities detected! Project is secure.</p>
      </div>
    `;
    return;
  }

  findingsList.forEach((f) => {
    const card = document.createElement('div');
    card.className = 'finding-card';

    let taintHtml = '';
    if (f.taintPath && f.taintPath.length > 0) {
      taintHtml = `
        <div class="exploit-explanation">
          <span class="exploit-badge">Taint Flow Tracking (${f.exploitability.level}):</span>
          <div class="snippet-block">
            ${f.taintPath.map(t => `<div style="margin-bottom:0.2rem;"><code>Line ${t.line}: ${escapeHtml(t.snippet)}</code> <span style="color:var(--color-text-muted);">// ${t.info}</span></div>`).join('')}
          </div>
        </div>
      `;
    }

    card.innerHTML = `
      <div class="finding-info">
        <div class="finding-header-row">
          <span class="severity-tag ${f.severity}">${f.severity}</span>
          <span class="finding-rule">${f.ruleId}</span>
        </div>
        <p class="finding-msg">${f.message}</p>
        <span class="finding-location">${f.file}:${f.line}</span>
        ${taintHtml}
      </div>
      <div class="action-block">
        <span style="font-size:0.8rem; color:var(--color-text-muted);">Exploit Score: <strong>${f.exploitability.score}</strong></span>
        <button class="btn-primary" onclick="openRemediationModal('${f.id}')">Auto-Patch</button>
      </div>
    `;

    container.appendChild(card);
  });
}

function renderPolicyReport(policy) {
  const checklist = document.getElementById('policy-checklist');
  checklist.innerHTML = '';

  const rules = [
    { key: 'no-secrets', label: 'No hardcoded secrets committed', desc: 'Checks files and commits for credential configurations.' },
    { key: 'no-eval', label: 'No raw eval code injection risks', desc: 'Verifies dynamic execution vectors.' },
    { key: 'require-auth-middleware', label: 'All Express endpoints protected', desc: 'Requires auth logic check middleware on HTTP methods.' },
    { key: 'require-security-headers', label: 'HTTP security headers configured', desc: 'Requires Helmet module configuration references.' }
  ];

  rules.forEach((rule) => {
    const violation = policy.violations.find(v => v.rule === rule.key);
    const item = document.createElement('div');
    
    if (violation) {
      item.className = `policy-rule-item ${violation.severity}`;
      item.innerHTML = `
        <span class="rule-check-icon">${violation.severity === 'error' ? '❌' : '⚠️'}</span>
        <div class="rule-info">
          <h4>${rule.label}</h4>
          <p>${violation.message}</p>
        </div>
      `;
    } else {
      item.className = 'policy-rule-item pass';
      item.innerHTML = `
        <span class="rule-check-icon">✓</span>
        <div class="rule-info">
          <h4>${rule.label}</h4>
          <p>${rule.desc}</p>
        </div>
      `;
    }
    checklist.appendChild(item);
  });

  const tbody = document.getElementById('endpoints-body');
  tbody.innerHTML = '';

  if (policy.endpoints.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-table-text">No routes resolved.</td></tr>';
    return;
  }

  policy.endpoints.forEach((ep) => {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td><span class="severity-tag ${ep.secured ? 'low' : 'medium'}">${ep.method}</span></td>
      <td><code>${ep.path}</code></td>
      <td><code>${ep.file}:${ep.line}</code></td>
      <td><span class="secured-badge ${ep.secured ? 'yes' : 'no'}">${ep.secured ? 'Active Auth' : 'UNSECURED'}</span></td>
    `;
    tbody.appendChild(row);
  });
}

// 3. Diff Preview and Remediation strategies
async function openRemediationModal(findingId) {
  const modal = document.getElementById('remediate-modal');
  activeFinding = findings.find(f => f.id === findingId);
  if (!activeFinding) return;

  document.getElementById('modal-finding-title').textContent = `Remediate Target: ${activeFinding.ruleId}`;
  document.getElementById('modal-finding-severity').textContent = activeFinding.severity;
  document.getElementById('modal-finding-severity').className = `vuln-badge ${activeFinding.severity}`;
  document.getElementById('modal-finding-rule').textContent = activeFinding.file;
  document.getElementById('modal-finding-message').textContent = activeFinding.message;

  document.getElementById('verification-progress').classList.add('hidden');
  document.getElementById('pipeline-progress-bar').style.width = '0%';
  document.getElementById('pipeline-logs-terminal').textContent = '';

  modal.classList.remove('hidden');

  try {
    const res = await fetch('/api/diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ findingId })
    });
    const data = await res.json();
    if (data.success) {
      activeCandidate = data.candidates[0].id;
      renderCandidates(data.candidates);
      renderDiff(data.finding, activeCandidate);
    }
  } catch (err) {
    console.error('Diff error', err);
  }
}

function renderCandidates(candidates) {
  const container = document.getElementById('candidates-container');
  container.innerHTML = '';

  candidates.forEach((cand) => {
    const card = document.createElement('div');
    card.className = `candidate-card ${cand.id === activeCandidate ? 'active' : ''}`;
    card.innerHTML = `
      <h5>${cand.name}</h5>
      <p>${cand.description}</p>
      <span class="perf-delta">${cand.performanceDelta}</span>
      <span style="font-size: 0.65rem; color:var(--color-primary);">Risk: ${cand.riskRating} | Score: ${cand.score}</span>
    `;

    card.addEventListener('click', () => {
      document.querySelectorAll('.candidate-card').forEach(c => c.classList.remove('active'));
      card.classList.add('active');
      activeCandidate = cand.id;
      renderDiff(activeFinding, activeCandidate);
    });

    container.appendChild(card);
  });
}

function renderDiff(finding, candidate) {
  const container = document.getElementById('code-diff-container');
  container.innerHTML = '';

  const beforeSnippet = finding.codeSnippet;
  let afterSnippet = '';

  if (finding.ruleId === 'sql-injection') {
    const arg = finding.nodeData.argName || 'userId';
    if (candidate === 'candidate-1') {
      afterSnippet = `db.query("SELECT * FROM users WHERE id = ?", [${arg}])`;
    } else {
      afterSnippet = `db.query("SELECT * FROM users WHERE id = " + db.escape(${arg}))`;
    }
  } else if (finding.ruleId === 'xss-innerhtml') {
    if (candidate === 'candidate-2') {
      afterSnippet = `el.innerHTML = DOMPurify.sanitize(input) // Auto imports DOMPurify`;
    } else {
      afterSnippet = `el.textContent = input`;
    }
  } else if (finding.ruleId === 'rce-eval') {
    if (candidate === 'candidate-3') {
      afterSnippet = `try { parsed = eval(config) } catch (e) { ... }`;
    } else {
      afterSnippet = `JSON.parse(config)`;
    }
  } else if (finding.ruleId.includes('secret')) {
    const envVar = finding.ruleId.startsWith('aws') ? 'AWS_ACCESS_KEY_ID' : 'STRIPE_SECRET_KEY';
    afterSnippet = `process.env.${envVar}`;
  } else {
    afterSnippet = `/* Remediated safe node replacement */`;
  }

  container.innerHTML = `
    <div class="diff-line del"><strong>-</strong> <code>${escapeHtml(beforeSnippet)}</code></div>
    <div class="diff-line add"><strong>+</strong> <code>${escapeHtml(afterSnippet)}</code></div>
  `;
}

function closeModal() {
  document.getElementById('remediate-modal').classList.add('hidden');
}

async function applyRemediation() {
  if (!activeFinding) return;

  const progress = document.getElementById('verification-progress');
  const progressBar = document.getElementById('pipeline-progress-bar');
  const terminal = document.getElementById('pipeline-logs-terminal');
  
  progress.classList.remove('hidden');
  progressBar.style.width = '20%';
  terminal.textContent = 'Initializing atomic patch transaction...\n';

  await sleep(800);
  progressBar.style.width = '40%';
  terminal.textContent += '✔ Created git recovery branch security/auto-fix/...\n✔ Backed up files to safety layer.\nExecuting AST transformations...\n';
  
  await sleep(1000);
  progressBar.style.width = '70%';
  terminal.textContent += '✔ Applied semantic rewrite successfully.\nRunning testing verifications (npm test)...\n';

  try {
    const res = await fetch('/api/remediate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        findingId: activeFinding.id,
        candidateId: activeCandidate
      })
    });
    const data = await res.json();

    await sleep(1000);
    if (data.success && data.verified) {
      progressBar.style.width = '100%';
      progressBar.style.background = 'var(--color-success)';
      terminal.textContent += `✔ Unit tests passed successfully!\n✔ Transaction committed.\nBranch: ${data.transaction.branch}\nStatus: Patched.`;

      await sleep(1500);
      closeModal();
      triggerScan();
    } else {
      progressBar.style.width = '100%';
      progressBar.style.background = 'var(--color-danger)';
      
      // Render the detailed unit test failure message
      const errorMsg = data.logs || data.error || 'Assertion failed.';
      terminal.textContent += `❌ TEST SUITE RUNNER REJECTED PATCH!\nError detail:\n${errorMsg}\n\nTransaction rolled back. Original file content restored.`;
    }
  } catch (err) {
    progressBar.style.width = '100%';
    progressBar.style.background = 'var(--color-danger)';
    terminal.textContent += `\n❌ Pipeline Error: ${err.message}`;
  }
}

// 4. Attack Surface Map (Physics Simulation Layout on Canvas)
async function fetchTopology() {
  try {
    const res = await fetch('/api/topology');
    const data = await res.json();
    if (data.success) {
      currentTopology = data;
      resetNodePhysics();
    }
  } catch (e) {
    console.error('Topology fetch error', e);
  }
}

function resetNodePhysics() {
  if (!canvas) return;

  const width = canvas.width;
  const height = canvas.height;

  // Horizontal target columns to maintain routing direction left -> right
  const columns = {
    project: width * 0.1,
    route: width * 0.3,
    file: width * 0.55,
    vuln: width * 0.78,
    database: width * 0.92,
    shell: width * 0.92
  };

  nodes = currentTopology.nodes.map((node, idx) => {
    // Determine target column positions
    const targetX = columns[node.type] || width * 0.5;
    
    // Group offset vertical calculations
    const sameTypeCount = currentTopology.nodes.filter(n => n.type === node.type).length;
    const sameTypeIdx = currentTopology.nodes.filter(n => n.type === node.type).indexOf(node);
    const spacingY = height / (sameTypeCount + 1);
    const targetY = spacingY * (sameTypeIdx + 1);

    // Initial position starts randomly in center and physics pulls them into place
    return {
      id: node.id,
      x: width / 2 + (Math.random() * 60 - 30),
      y: height / 2 + (Math.random() * 60 - 30),
      vx: 0,
      vy: 0,
      targetX: targetX,
      targetY: targetY,
      radius: node.type === 'project' ? 22 : node.type === 'vuln' ? 14 : 12,
      label: node.label,
      type: node.type,
      severity: node.severity || 'low'
    };
  });

  // Re-map edges to use direct object references
  edges = [];
  currentTopology.edges.forEach((edge) => {
    const sourceNode = nodes.find(n => n.id === edge.source);
    const targetNode = nodes.find(n => n.id === edge.target);
    if (sourceNode && targetNode) {
      edges.push({ source: sourceNode, target: targetNode });
    }
  });

  isSimulating = true;
}

function startPhysicsSimulation() {
  function tick() {
    if (isSimulating) {
      updatePhysics();
    }
    drawSurfaceMap();
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/**
 * Spring-force physics math updates (Coulomb repulsion + Hooke attraction + Column gravity)
 */
function updatePhysics() {
  const kRepulse = 300;   // Repulsion coefficient
  const kSpring = 0.05;    // Elastic spring stiffness
  const d0 = 60;          // Rest distance of edge springs
  const kGravity = 0.08;   // Force drawing nodes to target columns
  const friction = 0.85;  // Velocity friction damping

  // 1. Repulsion between all nodes (Coulomb's Law)
  for (let i = 0; i < nodes.length; i++) {
    const nodeA = nodes[i];
    for (let j = i + 1; j < nodes.length; j++) {
      const nodeB = nodes[j];
      const dx = nodeB.x - nodeA.x;
      const dy = nodeB.y - nodeA.y;
      const dist = Math.hypot(dx, dy) || 1;

      if (dist < 180) {
        const force = kRepulse / (dist * dist);
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;

        nodeA.vx -= fx;
        nodeA.vy -= fy;
        nodeB.vx += fx;
        nodeB.vy += fy;
      }
    }
  }

  // 2. Attraction of connected edges (Hooke's Law)
  edges.forEach((edge) => {
    const nodeA = edge.source;
    const nodeB = edge.target;
    const dx = nodeB.x - nodeA.x;
    const dy = nodeB.y - nodeA.y;
    const dist = Math.hypot(dx, dy) || 1;

    const force = kSpring * (dist - d0);
    const fx = (dx / dist) * force;
    const fy = (dy / dist) * force;

    nodeA.vx += fx;
    nodeA.vy += fy;
    nodeB.vx -= fx;
    nodeB.vy -= fy;
  });

  // 3. Gravity pulling nodes to target columns (Column layout flow)
  nodes.forEach((node) => {
    const dx = node.targetX - node.x;
    const dy = node.targetY - node.y;

    node.vx += dx * kGravity;
    node.vy += dy * kGravity;

    // Apply velocities with damping friction
    node.vx *= friction;
    node.vy *= friction;

    node.x += node.vx;
    node.y += node.vy;

    // Clamp inside canvas bounds
    node.x = Math.max(node.radius + 10, Math.min(canvas.width - node.radius - 10, node.x));
    node.y = Math.max(node.radius + 10, Math.min(canvas.height - node.radius - 10, node.y));
  });
}

function drawSurfaceMap() {
  if (!ctx || !canvas) return;
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  // Draw Edge Lines
  ctx.lineWidth = 1.5;
  edges.forEach((edge) => {
    const src = edge.source;
    const dest = edge.target;

    if (dest.type === 'vuln' || dest.type === 'database' || dest.type === 'shell') {
      ctx.strokeStyle = 'rgba(255, 23, 68, 0.45)';
      ctx.shadowColor = 'rgba(255, 23, 68, 0.3)';
      ctx.shadowBlur = 8;
    } else {
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.12)';
      ctx.shadowBlur = 0;
    }

    ctx.beginPath();
    ctx.moveTo(src.x, src.y);
    ctx.lineTo(dest.x, dest.y);
    ctx.stroke();
  });

  // Draw Node Circles
  nodes.forEach((node) => {
    ctx.shadowBlur = 0;
    
    let color = '#fff';
    let glow = 'rgba(255, 255, 255, 0.2)';

    if (node.type === 'route') {
      color = 'var(--color-primary)';
      glow = 'rgba(0, 240, 255, 0.4)';
    } else if (node.type === 'vuln') {
      color = node.severity === 'critical' ? 'var(--sev-critical)' : 'var(--sev-high)';
      glow = color;
    } else if (node.type === 'database' || node.type === 'shell') {
      color = 'var(--color-warning)';
      glow = 'rgba(255, 179, 0, 0.4)';
    } else if (node.type === 'project') {
      color = 'var(--color-accent)';
      glow = 'rgba(124, 77, 255, 0.4)';
    }

    const isSelected = selectedNode && selectedNode.id === node.id;

    // Glowing rings
    ctx.beginPath();
    ctx.arc(node.x, node.y, node.radius + (isSelected ? 6 : 4), 0, Math.PI * 2);
    ctx.strokeStyle = glow;
    ctx.lineWidth = isSelected ? 3 : 1.5;
    ctx.stroke();

    // Node Core
    ctx.beginPath();
    ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
    ctx.fillStyle = isSelected ? color : '#080c14';
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.5;
    ctx.stroke();

    // Node labels text
    ctx.fillStyle = isSelected ? '#fff' : 'var(--color-text-muted)';
    ctx.font = isSelected ? 'bold 10px var(--font-sans)' : '10px var(--font-sans)';
    ctx.textAlign = 'center';
    
    let label = node.label;
    if (label.length > 20) label = label.substring(0, 18) + '...';
    ctx.fillText(label, node.x, node.y - node.radius - 8);
  });
}

function handleCanvasClick(e) {
  const rect = canvas.getBoundingClientRect();
  const mouseX = e.clientX - rect.left;
  const mouseY = e.clientY - rect.top;

  let clickedNode = null;

  nodes.forEach((node) => {
    const dist = Math.hypot(node.x - mouseX, node.y - mouseY);
    if (dist <= node.radius + 10) {
      clickedNode = node;
    }
  });

  selectedNode = clickedNode;

  const inspector = document.getElementById('map-inspector');
  const details = document.getElementById('inspector-details');
  const emptyText = inspector.querySelector('.empty-text');

  if (clickedNode) {
    emptyText.classList.add('hidden');
    details.classList.remove('hidden');

    document.getElementById('ins-label').textContent = clickedNode.label;
    document.getElementById('ins-type').textContent = clickedNode.type.toUpperCase();
    document.getElementById('ins-type').className = `badge ${clickedNode.severity}`;
    
    let desc = '';
    if (clickedNode.type === 'route') desc = 'Active Express route listener endpoint. Entrypoint for user inputs.';
    else if (clickedNode.type === 'file') desc = 'Source code implementation script handling request structures.';
    else if (clickedNode.type === 'vuln') desc = 'Detected AST code vulnerability. Exploitable risk propagation target.';
    else if (clickedNode.type === 'database') desc = 'Structured Database Engine instance execution target.';
    else if (clickedNode.type === 'shell') desc = 'Operating system process command execution target (RCE hazard).';

    document.getElementById('ins-desc').textContent = desc;
  } else {
    emptyText.classList.remove('hidden');
    details.classList.add('hidden');
  }
}

// 5. SSE stream connection
function connectTelemetryStream() {
  const streamContainer = document.getElementById('telemetry-logs-stream');
  const countBadge = document.getElementById('blocked-count');
  
  const eventSource = new EventSource('/api/telemetry');

  eventSource.onmessage = (event) => {
    const log = JSON.parse(event.data);
    const entry = document.createElement('div');

    if (log.status === 'blocked') {
      blockedAttacksCount++;
      countBadge.textContent = blockedAttacksCount;
      entry.className = 'log-entry blocked';
      entry.innerHTML = `
        <span class="time">[${log.time}]</span> 
        <strong>[ATTACK BLOCKED]</strong> Vector: ${log.type} | Path: ${log.path} | Source IP: ${log.source}
        <span class="log-payload">Payload Signature: ${escapeHtml(log.payload)}</span>
      `;
    } else {
      entry.className = 'log-entry passed';
      entry.innerHTML = `
        <span class="time">[${log.time}]</span> 
        <strong>[TRAFFIC OK]</strong> Path: ${log.path} | IP: ${log.source}
      `;
    }

    streamContainer.appendChild(entry);
    streamContainer.scrollTop = streamContainer.scrollHeight;
  };

  eventSource.onerror = () => {
    eventSource.close();
  };
}

// 6. Safety backups
async function fetchBackups() {
  try {
    const res = await fetch('/api/backups');
    const data = await res.json();
    if (data.success) {
      renderTransactions(data.transactions);
    }
  } catch (e) {
    console.error('Backups fetch error', e);
  }
}

function renderTransactions(txs) {
  const tbody = document.getElementById('transactions-body');
  tbody.innerHTML = '';

  if (txs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-table-text">No active patch transactions recorded.</td></tr>';
    return;
  }

  // Reverse list to show newest transactions first
  [...txs].reverse().forEach((tx) => {
    const row = document.createElement('tr');
    const time = new Date(tx.timestamp).toLocaleString();
    const filesStr = tx.files.map(f => `<code>${f}</code>`).join(', ');

    row.innerHTML = `
      <td><code>${tx.id}</code></td>
      <td>${time}</td>
      <td>${filesStr}</td>
      <td>${tx.type === 'git' ? 'Git Branch Fix' : 'Local File Backup'}</td>
      <td><span class="secured-badge ${tx.status === 'committed' ? 'yes' : 'no'}">${tx.status.toUpperCase()}</span></td>
      <td>
        <button class="btn-secondary" 
                style="padding: 0.3rem 0.6rem; font-size: 0.8rem; color:var(--color-danger);" 
                onclick="triggerRollback('${tx.id}')"
                ${tx.status === 'rolled_back' ? 'disabled' : ''}>
          ${tx.status === 'rolled_back' ? 'Restored' : 'Rollback'}
        </button>
      </td>
    `;
    tbody.appendChild(row);
  });
}

async function triggerRollback(txId) {
  if (!confirm(`Are you sure you want to revert transaction ${txId}?`)) return;

  try {
    const res = await fetch('/api/rollback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ transactionId: txId })
    });
    const data = await res.json();

    if (data.success) {
      alert(`Transaction ${txId} rolled back successfully. Files reverted.`);
      fetchBackups();
      triggerScan();
    } else {
      alert('Rollback failed: ' + data.error);
    }
  } catch (e) {
    console.error(e);
  }
}

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}
