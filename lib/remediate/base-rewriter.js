const fs = require('fs');
const path = require('path');

class BaseRewriter {
  constructor(projectRoot = '') {
    this.projectRoot = projectRoot;
  }

  /**
   * Abstract method: apply remediation changes to the file.
   * Must be overridden by subclasses.
   */
  applyPatch(filePath, finding, candidateId = 'candidate-1') {
    throw new Error('applyPatch must be implemented by subclass');
  }

  /**
   * Generates a line-by-line red/green diff output representation of the changes.
   */
  generateDiff(original, patched) {
    const origLines = original.split('\n');
    const patchLines = patched.split('\n');
    
    let diff = [];
    origLines.forEach(line => {
      diff.push(`- ${line}`);
    });
    patchLines.forEach(line => {
      diff.push(`+ ${line}`);
    });
    return diff.join('\n');
  }

  /**
   * Saves a backup copy of the target file inside the .sentinel/backups folder.
   */
  backupFile(filePath, txId) {
    const relativePath = path.relative(this.projectRoot, filePath);
    const backupDir = path.join(this.projectRoot, '.sentinel', 'backups', txId);
    if (!fs.existsSync(backupDir)) {
      fs.mkdirSync(backupDir, { recursive: true });
    }
    const backupPath = path.join(backupDir, path.basename(filePath));
    fs.copyFileSync(filePath, backupPath);
    return backupPath;
  }
}

module.exports = BaseRewriter;
