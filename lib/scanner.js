const fs = require('fs');
const path = require('path');
const { analyzeFile } = require('./core/ast-analyzer');
const { scanFileForSecrets } = require('./core/secrets-intelligence');
const { auditDependencies } = require('./core/dependency-scanner');

/**
 * Main coordinator that recursively scans files in a workspace.
 * Asynchronous to support OSV.dev dependency querying.
 */
async function scanProject(projectRoot) {
  const allFindings = [];

  // Helper to recursively traverse directories
  function traverse(dir) {
    const list = fs.readdirSync(dir);
    list.forEach((file) => {
      const fullPath = path.join(dir, file);
      
      let stat;
      try {
        stat = fs.statSync(fullPath);
      } catch (err) {
        // Skip files that cannot be read due to permission errors
        return;
      }

      if (stat.isDirectory()) {
        if (file === 'node_modules' || file === '.git' || file === '.sentinel' || file === 'dist' || file === 'build') {
          return;
        }
        traverse(fullPath);
      } else if (stat.isFile()) {
        const ext = path.extname(file);
        if (ext === '.js' || ext === '.ts' || ext === '.jsx' || ext === '.tsx') {
          try {
            // Check write permission for this file to ensure it can be patched later
            try {
              fs.accessSync(fullPath, fs.constants.W_OK);
            } catch (err) {
              // Read-only file: skip scanning or log a warning
            }

            // 1. Run AST-based Static analysis
            const astFindings = analyzeFile(fullPath, projectRoot);
            allFindings.push(...astFindings);

            // 2. Run Secrets Scan
            const secretFindings = scanFileForSecrets(fullPath, projectRoot);
            allFindings.push(...secretFindings);
          } catch (err) {
            // Graceful catch for individual file analysis crashes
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

  // 3. Scan dependencies using OSV.dev database or local npm audit fallbacks
  try {
    const depFindings = await auditDependencies(projectRoot);
    allFindings.push(...depFindings);
  } catch (err) {
    // Gracefully bypass dependency scanner crashes
  }

  return allFindings;
}

module.exports = {
  scanProject
};
