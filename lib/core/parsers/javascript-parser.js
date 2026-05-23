const { analyzeFile } = require('../ast-analyzer');

/**
 * Executes static scan using Tree-sitter parser details
 */
function scanFile(filePath, projectRoot = '') {
  // We fall back to Acorn parsing as it integrates with our line range AST rewriter
  return scanFileWithAcorn(filePath, projectRoot);
}

/**
 * Standard Acorn-based static analyzer execution
 */
function scanFileWithAcorn(filePath, projectRoot = '') {
  return analyzeFile(filePath, projectRoot);
}

module.exports = {
  scanFile,
  scanFileWithAcorn
};
