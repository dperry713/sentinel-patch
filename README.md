# SentinelPatch v3.0 🛡️

SentinelPatch is a **Context-Aware Automated Security Remediation Platform** designed for modern Node.js applications. It goes beyond simple regex scanning to conduct scope-aware AST taint analysis (tracking user inputs to vulnerable system execution sinks), dynamically queries the OSV.dev vulnerability database, applies verified semantic AST patches, and hosts an interactive glassmorphic control plane dashboard.

---

## 🐙 GitHub Repository Configuration

To set up this project on GitHub, use the following metadata:

### Suggested Description
> "A context-aware, self-healing security scanning and remediation platform for Node.js. Traces AST taint data flows from inputs to sinks, resolves OSV.dev vulnerabilities, and automatically applies verified patches via a glassmorphic spring-physics control plane."

### Suggested Topics
Configure the following topics on your GitHub repository settings:
`ast-static-analysis` • `vulnerability-scanner` • `self-healing-code` • `automated-remediation` • `security-audit` • `nodejs` • `ci-cd-security` • `taint-analysis` • `application-security` • `sast` • `dependency-scanner` • `devsecops`

---

## 📐 Platform Architecture

The diagram below illustrates how SentinelPatch traverses source files, audits security policies, performs sandbox test-verifications, and records atomic recovery checkpoints.

```mermaid
flowchart TB
    subgraph Scanning [1. Context-Aware Scan Stage]
        FS_Walk[Workspace File Walker] --> AST_Parse[AST Parsing: Acorn]
        AST_Parse --> Taint_Trace[Taint Flow Tracker]
        Taint_Trace --> Exploit_Score[Exploitability Scorer]
        FS_Walk --> OSV_API[OSV.dev Vulnerability DB Fetcher]
    end

    subgraph Evaluation [2. Policy Audit Stage]
        Exploit_Score & OSV_API --> Policy_Engine[Policy Auditing Engine]
        Policy_Engine -->|.sentinel-policy.json| Compliance_Report[Compliance Report]
    end

    subgraph Remediation [3. Verified Remediation Pipeline]
        Compliance_Report -->|Unresolved Issues| Strategy_Gen[Remediation Strategy Generator]
        Strategy_Gen --> AST_Rewrite[Semantic Code Rewriter]
        AST_Rewrite --> Backup_Layer[Git / Local Backup Transaction]
        Backup_Layer --> Test_Sandbox[Sandbox Test Verification]
        Test_Sandbox -->|Passed| Commit_Tx[Commit git/file transaction]
        Test_Sandbox -->|Failed| Revert_Tx[Revert files to backup state]
    end
```

---

## 🔍 Context-Aware Taint Analysis Engine

Unlike standard pattern-matching (regex) scanners that trigger false positives on commented code or inert strings, SentinelPatch builds and walks an **Abstract Syntax Tree (AST)** using `acorn` and `acorn-walk`. 

It tracks data flows dynamically from **Sources** to **Sinks**:
- **Sources**: Request parameters (`req.query.username`, `req.body.password`, `req.params.id`, `process.argv`).
- **Sinks**: Vulnerable system functions (`eval()`, `child_process.exec()`, dynamic SQL queries, and local file access APIs like `fs.readFile()`).

### Taint Propagation Example
Consider this vulnerable endpoint in `server.js`:
```javascript
app.get('/api/users/profile', (req, res) => {
  const userId = req.query.id; // SOURCE (Tainted variable: userId)
  const sql = "SELECT * FROM users WHERE id = " + userId; // Propagation (sql is tainted)
  const data = db.query(sql); // SINK (Tainted variable reaches database sink!)
  res.send({ user: data.results[0] });
});
```
SentinelPatch v3.0 traces `req.query.id` $\rightarrow$ `userId` $\rightarrow$ `sql` $\rightarrow$ `db.query(sql)` and reports a **Critical SQL Injection** with a step-by-step Taint Flow Path.

---

## 🛠️ Vulnerability Rules & Patching Strategies

| Rule ID | Severity | Description | Remediation Strategy Options |
| :--- | :--- | :--- | :--- |
| **`sql-injection`** | Critical | Dynamic inputs concatenated inside database queries. | **Strategy 1 (Recommended)**: AST Parameterization rewriting.<br>**Strategy 2**: Parameter variable escaping via `db.escape()`. |
| **`rce-eval`** | Critical | Raw JS execution via `eval()`. | **Strategy 1 (Recommended)**: Parse with `JSON.parse()`. |
| **`path-traversal`** | High | Directory traversal (Local File Inclusion) via filesystem operations. | **Strategy 1 (Recommended)**: Wrap path arguments in `path.basename()`. |
| **`xss-innerhtml`** | High | Direct DOM writes that bypass HTML escaping. | **Strategy 1 (Recommended)**: Replace `.innerHTML` with `.textContent`.<br>**Strategy 2**: Sanitize HTML strings using `DOMPurify.sanitize()`. |
| **`aws-access-key`** | Critical | Exposed cloud keys in source code files. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`mongodb-connection-string`** | Critical | Exposed MongoDB connection credentials. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`stripe-secret-key`** | Critical | Exposed payment credentials in code files. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`slack-webhook-url`** | High | Exposed notification URLs. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`private-pem-key`** | Critical | Leaked private key files. | **Strategy 1 (Recommended)**: Relocate keys to local files/vault. |
| **`syntax-parsing-error`** | Low | Invalid ES6/JS syntax blocking standard scans. | **Manual fix**: Gracefully flagged as warnings without crashing scanner. |
| **`vuln-dep-[name]`** | Variable | Vulnerable dependency parsed via OSV.dev API queries. | **Strategy 1 (Recommended)**: Auto-bump version to fix targets in `package.json`. |

---

## 📊 Control Plane REST API Specification

The Express backend hosts the following endpoints to coordinate the control plane dashboard:

### 1. Scan Target Project
- **Endpoint**: `POST /api/scan`
- **Payload**: `{"path": "string"}` (Optional target path, defaults to demo project)
- **Response**:
  ```json
  {
    "success": true,
    "targetProject": "C:/Users/d/.../scratch/sentinel-patch/demo/advanced-vuln-project",
    "stats": { "total": 5, "critical": 4, "high": 1, "medium": 0, "low": 0 },
    "policy": { "passes": false, "score": 2.0, "violations": [] },
    "findings": []
  }
  ```

### 2. Fetch Patch Preview Diff
- **Endpoint**: `POST /api/diff`
- **Payload**: `{"findingId": "string"}`
- **Response**: Returns the code snippet finding, along with proposed patch candidates and detailed risk/performance parameters.

### 3. Apply Verified Patch
- **Endpoint**: `POST /api/remediate`
- **Payload**: `{"findingId": "string", "candidateId": "string"}`
- **Response**: Triggers an atomic transaction (backs up files or creates a branch), applies the AST rewrite, runs unit tests, commits on success, and reverts/rolls back on failures.

### 4. Topology Mapping
- **Endpoint**: `GET /api/topology`
- **Response**: Generates a nodes and edges graph topology:
  - Nodes: `route` (API Endpoint), `file` (Source file), `vuln` (Vulnerability), `database` / `shell` (Sinks).
  - Edges: Node connection arrays.

### 5. Rollback Recovery
- **Endpoint**: `POST /api/rollback`
- **Payload**: `{"transactionId": "string"}`
- **Response**: Reverts file changes and removes the git branches associated with the target transaction.

### 6. Threat Telemetry log
- **Endpoint**: `GET /api/telemetry`
- **Response**: Event-Stream (SSE) streaming mock WAF logs and threat signatures.

---

## 🖥️ Canvas spring-force Physics Engine

The Attack Surface Map utilizes a **Hooke-Coulomb Physics Simulation** on the Canvas rendering interface:
- **Coulomb Repulsion Force**:
  $$F_{rep} = \frac{k_{rep}}{d^2}$$
  Node circles repulse each other to optimize spacing and prevent overlap.
- **Hooke Elastic Attraction Force**:
  $$F_{att} = k_{spring} \times (d - d_0)$$
  Edges contract or expand connected nodes toward an equilibrium distance ($d_0 = 60px$).
- **Gravity-Column Alignment**:
  Forces nodes toward target columns depending on their type (Route, File, Vulnerability, Sink) to provide a clear left-to-right security data flow diagram.

---

## 🚀 Quickstart Guide

### 1. Installation
Install project dependencies in the directory root:
```bash
npm install
```

### 2. Launch the Control Plane Dashboard
Start the Express server hosting the API and UI:
```bash
node server.js
```
Open your browser and navigate to: **`http://localhost:3000`**

### 3. CLI Orchestration Usage
You can run audits directly from the CLI:
- **Scan Project**:
  ```bash
  node bin/cli.js scan demo/advanced-vuln-project
  ```
- **Incremental Scan** (changed files since last Git commit):
  ```bash
  node bin/cli.js scan demo/advanced-vuln-project --incremental
  ```
- **Policy Compliance Audit**:
  ```bash
  node bin/cli.js check demo/advanced-vuln-project --fail-on-critical
  ```
- **Autopilot Self-Healing** (auto-patch, test, and commit verified fixes):
  ```bash
  node bin/cli.js check demo/advanced-vuln-project --auto-patch
  ```

---

## 📜 Configuration (`.sentinel-policy.json`)

Define organization policies in a `.sentinel-policy.json` config at your project root:
```json
{
  "rules": {
    "no-secrets": "error",
    "no-eval": "error",
    "require-auth-middleware": "error",
    "require-security-headers": "warn"
  },
  "minScore": 7.5
}
```

---

## 📡 CI/CD Pipeline Integration (GitHub Actions)

Copy this file to `.github/workflows/sentinel-remediator.yml` to run SentinelPatch on Pull Requests:

```yaml
name: SentinelPatch Remediation Pipeline

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v3
        with:
          fetch-depth: 0

      - name: Setup Node.js
        uses: actions/setup-node@v3
        with:
          node-version: 18

      - name: Install Tool Dependencies
        run: |
          cd $GITHUB_WORKSPACE
          npm install

      - name: Run Policy Compliance Audit
        run: |
          node bin/cli.js check . --fail-on-critical
```
