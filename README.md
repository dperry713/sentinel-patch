# SentinelPatch v4.0 🛡️

SentinelPatch is a **Multi-Language Context-Aware Security Remediation Platform** powered by **Tree-sitter**. It conducts scope-aware Abstract Syntax Tree (AST) taint analysis to trace variables from request inputs directly to dangerous sinks across JavaScript/Typescript, Python, and Go applications. It also queries the OSV.dev vulnerability database, applies verified semantic AST patches, and hosts an interactive glassmorphic control plane dashboard.

---

## 🐙 GitHub Repository Configuration

To set up this project on GitHub, use the following metadata:

### Suggested Description
> "A multi-language, self-healing security scanning and remediation platform powered by Tree-sitter. Traces AST taint data flows from inputs to sinks for JS, Python, and Go, audits policies, and applies verified patches via a glassmorphic spring-physics control plane."

### Suggested Topics
Configure the following topics on your GitHub repository settings:
`ast-static-analysis` • `vulnerability-scanner` • `self-healing-code` • `automated-remediation` • `security-audit` • `nodejs` • `ci-cd-security` • `taint-analysis` • `tree-sitter` • `python-security` • `go-security` • `sast` • `devsecops`

---

## 📐 Platform Architecture

The diagram below illustrates how SentinelPatch traverses source files, Audits security policies, performs sandbox test-verifications, and records atomic recovery checkpoints.

```mermaid
flowchart TB
    subgraph Scanning [1. Context-Aware Scan Stage]
        FS_Walk[Workspace File Walker] --> Ext_Check{Extension Check}
        Ext_Check -->|.js / .ts| JS_Parse[acorn / tree-sitter-javascript]
        Ext_Check -->|.py| PY_Parse[tree-sitter-python]
        Ext_Check -->|.go| GO_Parse[tree-sitter-go]
        JS_Parse & PY_Parse & GO_Parse --> Taint_Trace[Taint Flow Tracker]
        Taint_Trace --> Exploit_Score[Exploitability Scorer]
        FS_Walk --> OSV_API[OSV.dev Vulnerability DB Fetcher]
    end

    subgraph Evaluation [2. Policy Audit Stage]
        Exploit_Score & OSV_API --> Policy_Engine[Policy Auditing Engine]
        Policy_Engine -->|.sentinel-policy.json| Compliance_Report[Compliance Report]
    end

    subgraph Remediation [3. Verified Remediation Pipeline]
        Compliance_Report -->|Unresolved JS/TS Issues| Strategy_Gen[Remediation Strategy Generator]
        Strategy_Gen --> AST_Rewrite[Semantic Code Rewriter]
        AST_Rewrite --> Backup_Layer[Git / Local Backup Transaction]
        Backup_Layer --> Test_Sandbox[Sandbox Test Verification]
        Test_Sandbox -->|Passed| Commit_Tx[Commit git/file transaction]
        Test_Sandbox -->|Failed| Revert_Tx[Revert files to backup state]
    end
```

---

## 🔌 Parser Layer & LanguageRegistry

We utilize `tree-sitter` to parse source code files into concrete syntax trees. The `LanguageRegistry` ([language-registry.js](file:///C:/Users/d/.gemini/antigravity/scratch/sentinel-patch/lib/core/language-registry.js)) coordinates extensions mapping and delegates to the consolidated parser layer located in `lib/parsers/`:
- **JavaScript & TypeScript** (`.js`, `.jsx`, `.ts`, `.tsx`): Uses `tree-sitter-javascript` (gracefully falls back to `acorn` if native bindings compile fails).
- **Python** (`.py`): Uses `tree-sitter-python` (falls back to regex-based line scope parser).
- **Go** (`.go`): Uses `tree-sitter-go` (falls back to regex-based line scope parser).

---

## 🌐 Multi-Language Support Status

SentinelPatch features first-class E2E support for multiple languages, driven by a centralized **Rule Engine** ([rule-engine.js](file:///C:/Users/d/.gemini/antigravity/scratch/sentinel-patch/lib/core/rule-engine.js)) which decouples rules from parsing logic.

### Supported Language Capabilities

| Language | AST Scanner | Fallback Scanner | Rules Supported | Auto-Remediation Support |
| :--- | :--- | :--- | :--- | :--- |
| **JavaScript / TypeScript** | Native Tree-sitter | Acorn AST | SQL Injection, RCE (eval/exec), Path Traversal, XSS (DOM + Response) | SQL parameterization & escaping, textContent conversion, path.basename wrapping, escapeHtml helper injection |
| **Python** | Native Tree-sitter | Regex AST Mapper | SQL Injection, RCE (eval/exec), Path Traversal, SSTI/XSS | SQL parameterization (tuple-based execution), ast.literal_eval conversion, os.path.basename wrapping, html.escape wrapping |
| **Go** | Native Tree-sitter | Regex AST Mapper | SQL Injection, RCE (exec), Path Traversal | Scanned & scored; manual review recommended. |

---

### Taint Propagation Sinks Mapped in Rule Engine

- **JavaScript / Node.js**:
  - Sources: `req.query`, `req.body`, `req.params`, `process.argv`
  - Sinks: `eval()`, `child_process.exec()`, `db.query()`, `res.send()`, `res.write()`, `document.write()`
- **Python / Flask**:
  - Sources: `request.args`, `request.form`, `sys.argv`
  - Sinks: `eval()`, `exec()`, `os.system()`, `subprocess.Popen()`, `open()`, `cursor.execute()`, `render_template_string()`
- **Go / net/http**:
  - Sources: `URL.Query()`, `FormValue()`, `os.Args`
  - Sinks: `db.Query()`, `db.QueryRow()`, `exec.Command()`, `os.Open()`

---

## 🛠️ Vulnerability Rules & Patching Strategies

| Rule ID | Severity | Description | Remediation Strategy Options |
| :--- | :--- | :--- | :--- |
| **`sql-injection`** | Critical | Dynamic inputs concatenated inside database queries (JS, Py, Go). | **Strategy 1 (Recommended)**: AST Parameterization rewriting (JS).<br>**Strategy 2**: Parameter variable escaping (JS). |
| **`rce-eval`** | Critical | Raw JS/Python code execution (JS, Py). | **Strategy 1 (Recommended)**: Parse with `JSON.parse()` (JS). |
| **`rce-exec`** | Critical | Shell command execution (JS, Py, Go). | **Strategy 1**: Wrap inside command argument arrays. |
| **`path-traversal`** | High | Directory traversal file access (JS, Py, Go). | **Strategy 1 (Recommended)**: Wrap path arguments in `path.basename()` (JS). |
| **`xss-innerhtml`** | High | Direct DOM writes that bypass HTML escaping (JS). | **Strategy 1 (Recommended)**: Replace `.innerHTML` with `.textContent`.<br>**Strategy 2**: Sanitize HTML strings using `DOMPurify.sanitize()`. |
| **`aws-access-key`** | Critical | Exposed cloud keys in source code files. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`mongodb-connection-string`** | Critical | Exposed MongoDB connection credentials. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`stripe-secret-key`** | Critical | Exposed payment credentials in code files. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`slack-webhook-url`** | High | Exposed notification URLs. | **Strategy 1 (Recommended)**: Extract to `.env` config variables. |
| **`private-pem-key`** | Critical | Leaked private key files. | **Strategy 1 (Recommended)**: Relocate keys to local files/vault. |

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
