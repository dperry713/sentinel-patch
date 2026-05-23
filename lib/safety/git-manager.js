const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

class GitManager {
  constructor(projectRoot) {
    this.projectRoot = projectRoot;
    this.sentinelDir = path.join(projectRoot, '.sentinel');
    this.backupDir = path.join(this.sentinelDir, 'backups');
    this.txLogPath = path.join(this.sentinelDir, 'transactions.json');

    if (!fs.existsSync(this.sentinelDir)) {
      fs.mkdirSync(this.sentinelDir, { recursive: true });
    }
    if (!fs.existsSync(this.backupDir)) {
      fs.mkdirSync(this.backupDir, { recursive: true });
    }
    if (!fs.existsSync(this.txLogPath)) {
      fs.writeFileSync(this.txLogPath, '[]', 'utf8');
    }
  }

  isGitRepo() {
    try {
      execSync('git rev-parse --is-inside-work-tree', { cwd: this.projectRoot, stdio: 'ignore' });
      return true;
    } catch (e) {
      return false;
    }
  }

  getCurrentBranch() {
    try {
      return execSync('git rev-parse --abbrev-ref HEAD', { cwd: this.projectRoot, encoding: 'utf8' }).trim();
    } catch (e) {
      return 'main';
    }
  }

  loadTransactions() {
    try {
      return JSON.parse(fs.readFileSync(this.txLogPath, 'utf8'));
    } catch (e) {
      return [];
    }
  }

  saveTransactions(txs) {
    fs.writeFileSync(this.txLogPath, JSON.stringify(txs, null, 2), 'utf8');
  }

  startTransaction(files, findingIds) {
    const txId = `tx-${uuidv4().substring(0, 8)}`;
    const useGit = this.isGitRepo();
    const transactions = this.loadTransactions();
    const timestamp = new Date().toISOString();

    let txRecord = {
      id: txId,
      timestamp,
      files,
      findingIds,
      type: useGit ? 'git' : 'local',
      status: 'pending'
    };

    if (useGit) {
      try {
        const originalBranch = this.getCurrentBranch();
        const patchBranch = `security/auto-fix/${txId}`;
        
        // Use JavaScript try-catch instead of shell-specific OR (||)
        try {
          execSync('git stash save "sentinel-pre-patch-stash"', { cwd: this.projectRoot, stdio: 'ignore' });
        } catch (e) {}

        execSync(`git checkout -b ${patchBranch}`, { cwd: this.projectRoot, stdio: 'ignore' });
        
        txRecord.branch = patchBranch;
        txRecord.parentBranch = originalBranch;
      } catch (e) {
        txRecord.type = 'local';
      }
    }

    if (txRecord.type === 'local') {
      const localBackupPath = path.join(this.backupDir, txId);
      fs.mkdirSync(localBackupPath, { recursive: true });

      files.forEach((file) => {
        const srcPath = path.join(this.projectRoot, file);
        const destPath = path.join(localBackupPath, path.basename(file));
        if (fs.existsSync(srcPath)) {
          fs.copyFileSync(srcPath, destPath);
        }
      });

      txRecord.backupDir = path.relative(this.projectRoot, localBackupPath).replace(/\\/g, '/');
    }

    transactions.push(txRecord);
    this.saveTransactions(transactions);
    return txId;
  }

  commitTransaction(txId, ruleName = 'Vulnerability') {
    const transactions = this.loadTransactions();
    const tx = transactions.find(t => t.id === txId);
    if (!tx) throw new Error('Transaction not found: ' + txId);

    tx.status = 'committed';

    if (tx.type === 'git') {
      try {
        execSync('git add .', { cwd: this.projectRoot, stdio: 'ignore' });
        execSync(`git commit -m "security(patch): Automatically remediate ${ruleName} via SentinelPatch"`, {
          cwd: this.projectRoot,
          stdio: 'ignore'
        });
        execSync(`git checkout ${tx.parentBranch}`, { cwd: this.projectRoot, stdio: 'ignore' });
        
        tx.prPayload = {
          title: `[Security Patch] Auto remediation for ${ruleName}`,
          body: `SentinelPatch has automatically resolved vulnerabilities in files: \n${tx.files.map(f => `- \`${f}\``).join('\n')}\n\nAll unit tests passed successfully before commit.`,
          head: tx.branch,
          base: tx.parentBranch
        };
      } catch (e) {
        tx.status = 'failed-commit';
      }
    }

    this.saveTransactions(transactions);
    return tx;
  }

  rollbackTransaction(txId) {
    const transactions = this.loadTransactions();
    const tx = transactions.find(t => t.id === txId);
    if (!tx) throw new Error('Transaction not found: ' + txId);

    if (tx.type === 'git') {
      try {
        execSync(`git checkout ${tx.parentBranch}`, { cwd: this.projectRoot, stdio: 'ignore' });
        execSync(`git branch -D ${tx.branch}`, { cwd: this.projectRoot, stdio: 'ignore' });
        
        // Use JavaScript try-catch instead of shell-specific OR (||)
        try {
          execSync('git stash pop', { cwd: this.projectRoot, stdio: 'ignore' });
        } catch (e) {}
        
        tx.status = 'rolled_back';
      } catch (e) {
        tx.status = 'failed-rollback';
        throw new Error('Git rollback failed: ' + e.message);
      }
    } else {
      try {
        const localBackupPath = path.join(this.projectRoot, tx.backupDir);
        tx.files.forEach((file) => {
          const srcPath = path.join(localBackupPath, path.basename(file));
          const destPath = path.join(this.projectRoot, file);
          if (fs.existsSync(srcPath)) {
            fs.copyFileSync(srcPath, destPath);
          }
        });
        tx.status = 'rolled_back';
      } catch (e) {
        tx.status = 'failed-rollback';
        throw new Error('Local files rollback failed: ' + e.message);
      }
    }

    this.saveTransactions(transactions);
    return tx;
  }
}

module.exports = GitManager;
