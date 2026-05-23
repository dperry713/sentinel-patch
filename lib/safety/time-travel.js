const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

class TimeTravelSnapshotter {
  constructor(projectRoot) {
    this.projectRoot = projectRoot;
    this.snapshotDir = path.join(projectRoot, '.sentinel', 'snapshots');

    if (!fs.existsSync(this.snapshotDir)) {
      fs.mkdirSync(this.snapshotDir, { recursive: true });
    }
  }

  createSnapshot(tag = 'Pre-scan Backup') {
    const snapshotId = `snapshot-${uuidv4().substring(0, 8)}`;
    const snapshotPath = path.join(this.snapshotDir, snapshotId);
    fs.mkdirSync(snapshotPath, { recursive: true });

    const targets = ['package.json', 'package-lock.json', '.env', '.sentinel-policy.json'];
    const filesSaved = [];

    targets.forEach((file) => {
      const srcPath = path.join(this.projectRoot, file);
      if (fs.existsSync(srcPath)) {
        fs.copyFileSync(srcPath, path.join(snapshotPath, file));
        filesSaved.push(file);
      }
    });

    const indexInfo = {
      id: snapshotId,
      timestamp: new Date().toISOString(),
      tag: tag,
      files: filesSaved
    };

    fs.writeFileSync(path.join(snapshotPath, 'metadata.json'), JSON.stringify(indexInfo, null, 2), 'utf8');
    this.updateIndex(indexInfo);
    return indexInfo;
  }

  loadIndex() {
    const indexPath = path.join(this.snapshotDir, 'index.json');
    if (!fs.existsSync(indexPath)) {
      return [];
    }
    try {
      return JSON.parse(fs.readFileSync(indexPath, 'utf8'));
    } catch (e) {
      return [];
    }
  }

  updateIndex(newSnapshot) {
    const index = this.loadIndex();
    index.push(newSnapshot);
    fs.writeFileSync(
      path.join(this.snapshotDir, 'index.json'),
      JSON.stringify(index, null, 2),
      'utf8'
    );
  }

  restoreSnapshot(snapshotId) {
    const snapshotPath = path.join(this.snapshotDir, snapshotId);
    if (!fs.existsSync(snapshotPath)) {
      throw new Error(`Snapshot ${snapshotId} does not exist.`);
    }

    const metadata = JSON.parse(fs.readFileSync(path.join(snapshotPath, 'metadata.json'), 'utf8'));
    metadata.files.forEach((file) => {
      const srcPath = path.join(snapshotPath, file);
      const destPath = path.join(this.projectRoot, file);
      fs.copyFileSync(srcPath, destPath);
    });

    return metadata;
  }
}

module.exports = TimeTravelSnapshotter;
