const assert = require('assert');
const { describe, it } = require('node:test');
const ruleEngine = require('../lib/rules/rule-engine');

describe('Rule Engine Unit Tests', () => {
  it('should load default rules for javascript, python, and go', () => {
    const jsRules = ruleEngine.getRulesForLanguage('javascript');
    const pyRules = ruleEngine.getRulesForLanguage('python');
    const goRules = ruleEngine.getRulesForLanguage('go');

    assert.ok(jsRules.length > 0, 'JavaScript rules should not be empty');
    assert.ok(pyRules.length > 0, 'Python rules should not be empty');
    assert.ok(goRules.length > 0, 'Go rules should not be empty');
  });

  it('should correctly identify sources for each language', () => {
    // JavaScript sources
    assert.strictEqual(ruleEngine.isSource('javascript', 'req.query.name'), true);
    assert.strictEqual(ruleEngine.isSource('javascript', 'req.body.id'), true);
    assert.strictEqual(ruleEngine.isSource('javascript', 'process.argv[2]'), true);
    assert.strictEqual(ruleEngine.isSource('javascript', 'const localVal = 1'), false);

    // Python sources
    assert.strictEqual(ruleEngine.isSource('python', 'request.args.get("name")'), true);
    assert.strictEqual(ruleEngine.isSource('python', 'request.form["data"]'), true);
    assert.strictEqual(ruleEngine.isSource('python', 'sys.argv[1]'), true);
    assert.strictEqual(ruleEngine.isSource('python', 'x = 42'), false);

    // Go sources
    assert.strictEqual(ruleEngine.isSource('go', 'r.URL.Query().Get("id")'), true);
    assert.strictEqual(ruleEngine.isSource('go', 'r.FormValue("name")'), true);
    assert.strictEqual(ruleEngine.isSource('go', 'os.Args[1]'), true);
    assert.strictEqual(ruleEngine.isSource('go', 'const val = "test"'), false);
  });

  it('should correctly retrieve sink rules for each language', () => {
    // JavaScript sinks
    const jsSql = ruleEngine.getSinkRule('javascript', 'db.query');
    assert.ok(jsSql);
    assert.strictEqual(jsSql.ruleId, 'sql-injection');
    assert.strictEqual(jsSql.severity, 'critical');

    const jsEval = ruleEngine.getSinkRule('javascript', 'eval');
    assert.ok(jsEval);
    assert.strictEqual(jsEval.ruleId, 'rce-eval');

    // Python sinks
    const pySql = ruleEngine.getSinkRule('python', 'cursor.execute');
    assert.ok(pySql);
    assert.strictEqual(pySql.ruleId, 'sql-injection');

    const pyEval = ruleEngine.getSinkRule('python', 'eval');
    assert.ok(pyEval);
    assert.strictEqual(pyEval.ruleId, 'rce-eval');

    // Go sinks
    const goSql = ruleEngine.getSinkRule('go', 'db.Query');
    assert.ok(goSql);
    assert.strictEqual(goSql.ruleId, 'sql-injection');

    const goExec = ruleEngine.getSinkRule('go', 'exec.Command');
    assert.ok(goExec);
    assert.strictEqual(goExec.ruleId, 'rce-exec');
  });
});
