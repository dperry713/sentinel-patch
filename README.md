# SentinelPatch v3.0 🛡️

SentinelPatch is a **Context-Aware Automated Security Remediation Platform** designed for modern Node.js applications. It goes beyond simple regex scanning to conduct scope-aware AST taint analysis (tracking user inputs to vulnerable system execution sinks), dynamically queries the OSV.dev vulnerability database, applies verified semantic AST patches, and hosts an interactive glassmorphic control plane dashboard.

---

## Key Features

1. **Context-Aware Static Taint Analysis**:
   - Traces variable scopes from inputs (`req.query`, `req.body`, etc.) directly to dangerous sinks (`eval()`, `child_process.exec()`, dynamic SQL queries, and local file access APIs).
   - Gracefully reports syntax errors without interrupting scans.
2. **Real-World Vulnerability Integrations**:
   - Queries the **OSV.dev REST API** dynamically to check for package CVEs and retrieve fix targets.
3. **Verified Multi-Strategy AST Remediation**:
   - Compiles multiple patching candidates (e.g. DOMPurify wrapping for DOM XSS, SQL Parameterization vs Escaping, path basename resolving for local path traversals).
   - Executes tests in a sandbox prior to commits, automatically rolling back changes if tests break.
4. **Interactive Control Plane Dashboard**:
   - Displays a canvas-based graph mapping entry routes to controllers and sinks using a dynamic spring-force layout.
   - Streams live runtime threat telemetry simulation.
5. **CI/CD Ready CLI**:
   - Enables policy enforcement (`--fail-on-critical`), auto-remediation (`--auto-patch`), and incremental scans (`--incremental`).

---

## Quickstart Guide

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

## Configuration (`.sentinel-policy.json`)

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

## CI/CD Pipeline Integration (GitHub Actions)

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
