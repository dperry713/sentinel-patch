const { analyzeWithTreeSitter } = require('../core/tree-sitter-analyzer');
const { analyzeFile } = require('../core/ast-analyzer');

/**
 * Executes static scan using Tree-sitter parser details
 */
function scanFile(filePath, projectRoot = '') {
  try {
    return analyzeWithTreeSitter(filePath, 'javascript', projectRoot);
  } catch (err) {
    return scanFileWithAcorn(filePath, projectRoot);
  }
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
