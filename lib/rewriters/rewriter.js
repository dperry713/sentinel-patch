const fs = require('fs');
const path = require('path');
const JavaScriptRewriter = require('./javascript-rewriter');
const PythonRewriter = require('./python-rewriter');
const GoRewriter = require('./go-rewriter');

/**
 * Resolves the root of the project by searching for markers upwards
 */
function findProjectRoot(filePath) {
  let current = path.dirname(filePath);
  while (current !== path.parse(current).root) {
    if (fs.existsSync(path.join(current, '.sentinel')) || 
        fs.existsSync(path.join(current, 'package.json')) || 
        fs.existsSync(path.join(current, '.git'))) {
      return current;
    }
    current = path.dirname(current);
  }
  return path.dirname(filePath);
}

/**
 * Rewrites a code file based on AST analysis findings.
 * Coordinates and delegates to language-specific rewriters.
 */
function applySemanticPatch(filePath, finding, candidateId = 'candidate-1') {
  const ext = path.extname(filePath).toLowerCase();
  const projectRoot = findProjectRoot(filePath);

  if (ext === '.js' || ext === '.jsx' || ext === '.ts' || ext === '.tsx') {
    const rewriter = new JavaScriptRewriter(projectRoot);
    return rewriter.applyPatch(filePath, finding, candidateId);
  } else if (ext === '.py') {
    const rewriter = new PythonRewriter(projectRoot);
    return rewriter.applyPatch(filePath, finding, candidateId);
  } else if (ext === '.go') {
    const rewriter = new GoRewriter(projectRoot);
    return rewriter.applyPatch(filePath, finding, candidateId);
  }

  return { success: false, error: `Unsupported file extension for semantic rewriting: ${ext}` };
}

module.exports = {
  applySemanticPatch
};
