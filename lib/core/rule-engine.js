const path = require('path');
const fs = require('fs');

class RuleEngine {
  constructor() {
    this.rules = new Map();
    this.setupDefaultRules();
  }

  setupDefaultRules() {
    // 1. JavaScript Rules
    this.registerRule('javascript', {
      ruleId: 'sql-injection',
      severity: 'critical',
      message: 'Database query containing dynamic inputs is vulnerable to SQL Injection.',
      sources: ['req.query', 'req.body', 'req.params', 'process.argv'],
      sinks: ['db.query', 'connection.query'],
      remediations: ['parameterization', 'escaping']
    });

    this.registerRule('javascript', {
      ruleId: 'rce-eval',
      severity: 'critical',
      message: 'Execution of code via eval() is critical and can lead to Remote Code Execution (RCE).',
      sources: ['req.query', 'req.body', 'req.params', 'process.argv'],
      sinks: ['eval'],
      remediations: ['json-parse']
    });

    this.registerRule('javascript', {
      ruleId: 'rce-exec',
      severity: 'critical',
      message: 'Command execution via child_process.exec() is highly vulnerable to command injection.',
      sources: ['req.query', 'req.body', 'req.params', 'process.argv'],
      sinks: ['child_process.exec', 'exec'],
      remediations: []
    });

    this.registerRule('javascript', {
      ruleId: 'path-traversal',
      severity: 'high',
      message: 'Unsanitized user input reaches filesystem API call, exposing the application to Path Traversal (LFI) risks.',
      sources: ['req.query', 'req.body', 'req.params', 'process.argv'],
      sinks: ['fs.readFile', 'fs.readFileSync', 'fs.createReadStream', 'fs.writeFile', 'fs.writeFileSync'],
      remediations: ['path-basename']
    });

    this.registerRule('javascript', {
      ruleId: 'xss-response-send',
      severity: 'high',
      message: 'Unescaped user input returned directly in HTTP response. Exposes clients to Cross-Site Scripting (XSS).',
      sources: ['req.query', 'req.body', 'req.params'],
      sinks: ['res.send', 'res.write'],
      remediations: ['escape-html']
    });

    this.registerRule('javascript', {
      ruleId: 'xss-innerhtml',
      severity: 'high',
      message: 'Direct DOM write via innerHTML could lead to Cross-Site Scripting (XSS).',
      sources: ['req.query', 'req.body', 'req.params'],
      sinks: ['document.write'],
      remediations: ['text-content', 'dompurify']
    });

    // 2. Python Rules
    this.registerRule('python', {
      ruleId: 'sql-injection',
      severity: 'critical',
      message: 'Python SQL Injection. Dynamic formatted string in database cursor execution.',
      sources: ['request.args', 'request.form', 'sys.argv'],
      sinks: ['cursor.execute', 'execute'],
      remediations: ['sqlite-parameterization']
    });

    this.registerRule('python', {
      ruleId: 'rce-eval',
      severity: 'critical',
      message: 'Python eval() call executes arbitrary code, causing Remote Code Execution (RCE).',
      sources: ['request.args', 'request.form', 'sys.argv'],
      sinks: ['eval', 'exec'],
      remediations: ['literal-eval']
    });

    this.registerRule('python', {
      ruleId: 'rce-exec',
      severity: 'critical',
      message: 'Shell command execution is vulnerable to command injection.',
      sources: ['request.args', 'request.form', 'sys.argv'],
      sinks: ['os.system', 'subprocess.Popen'],
      remediations: []
    });

    this.registerRule('python', {
      ruleId: 'path-traversal',
      severity: 'high',
      message: 'Unsanitized input reaches Python file open(), exposing server to Path Traversal (LFI) risks.',
      sources: ['request.args', 'request.form', 'sys.argv'],
      sinks: ['open'],
      remediations: ['path-basename']
    });

    this.registerRule('python', {
      ruleId: 'xss-flask-template',
      severity: 'high',
      message: 'Dynamic user parameters passed directly to Flask template string rendering. Exposes endpoint to Server-Side Template Injection (SSTI) / XSS.',
      sources: ['request.args', 'request.form'],
      sinks: ['render_template_string'],
      remediations: ['flask-escape']
    });

    // 3. Go Rules
    this.registerRule('go', {
      ruleId: 'sql-injection',
      severity: 'critical',
      message: 'Go SQL Injection. Dynamic formatted string in database query execution.',
      sources: ['URL.Query', 'FormValue', 'Args'],
      sinks: ['db.Query', 'db.QueryRow'],
      remediations: []
    });

    this.registerRule('go', {
      ruleId: 'rce-exec',
      severity: 'critical',
      message: 'OS Command execution via Go exec.Command() is vulnerable to command injection.',
      sources: ['URL.Query', 'FormValue', 'Args'],
      sinks: ['exec.Command'],
      remediations: []
    });

    this.registerRule('go', {
      ruleId: 'path-traversal',
      severity: 'high',
      message: 'Unsanitized input reaches Go os.Open(), exposing application to Path Traversal (LFI).',
      sources: ['URL.Query', 'FormValue', 'Args'],
      sinks: ['os.Open'],
      remediations: []
    });
  }

  registerRule(language, rule) {
    if (!this.rules.has(language)) {
      this.rules.set(language, []);
    }
    this.rules.get(language).push(rule);
  }

  getRulesForLanguage(language) {
    return this.rules.get(language) || [];
  }

  getSinkRule(language, calleeName) {
    const rules = this.getRulesForLanguage(language);
    return rules.find(r => r.sinks.includes(calleeName)) || null;
  }

  isSource(language, text) {
    const rules = this.getRulesForLanguage(language);
    return rules.some(r => r.sources.some(s => text.includes(s)));
  }
}

module.exports = new RuleEngine();
