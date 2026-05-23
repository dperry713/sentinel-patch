const fs = require('fs');
const path = require('path');
const languageRegistry = require('./parser/language-registry');
const { scanFileForSecrets } = require('./rules/secrets-intelligence');
const { auditDependencies } = require('./rules/dependency-scanner');

/**
 * Main coordinator that recursively scans files in a workspace.
 * Evaluates extension types against LanguageRegistry to select parsers.
 */
async function scanProject(projectRoot) {
  const allFindings = [];

  function traverse(dir) {
    const list = fs.readdirSync(dir);
    list.forEach((file) => {
      const fullPath = path.join(dir, file);
      
      let stat;
      try {
        stat = fs.statSync(fullPath);
      } catch (err) {
        return; // Skip if permissions block read
      }

      if (stat.isDirectory()) {
        if (file === 'node_modules' || file === '.git' || file === '.sentinel' || file === 'dist' || file === 'build') {
          return;
        }
        traverse(fullPath);
      } else if (stat.isFile()) {
        const ext = path.extname(file).toLowerCase();
        
        // 1. Run Language-specific Static AST scan if supported in Registry
        if (languageRegistry.hasSupport(fullPath)) {
          try {
            const parser = languageRegistry.getParser(fullPath);
            if (parser) {
              const langFindings = parser.scan(fullPath, projectRoot);
              allFindings.push(...langFindings);
            }
          } catch (e) {
            // Gracefully catch parser crashes
          }
        }

        // 2. Run common file secrets checks (for JS, Python, Go files)
        if (['.js', '.ts', '.jsx', '.tsx', '.py', '.go'].includes(ext)) {
          try {
            const secretFindings = scanFileForSecrets(fullPath, projectRoot);
            allFindings.push(...secretFindings);
          } catch (err) {
            // Gracefully catch secrets parser errors
          }
        }
      }
    });
  }

  // Execute workspace file traverse scan
  if (fs.existsSync(projectRoot)) {
    try {
      traverse(projectRoot);
    } catch (e) {}
  }

  // 3. Scan dependencies
  try {
    const depFindings = await auditDependencies(projectRoot);
    allFindings.push(...depFindings);
  } catch (err) {}

  return allFindings;
}

module.exports = {
  scanProject
};
