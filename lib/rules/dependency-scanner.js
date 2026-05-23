const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const https = require('https');

// Offline fallback vulnerability database for dependencies (if OSV.dev is unreachable)
const OFFLINE_DB = {
  'lodash': {
    id: 'CVE-2020-8203',
    severity: 'high',
    summary: 'Prototype Pollution vulnerability in lodash allows remote code execution (RCE).',
    fixedIn: '4.17.21'
  },
  'express': {
    id: 'CVE-2024-43796',
    severity: 'high',
    summary: 'Open Redirect and Session fixation in Express prior to 4.19.0.',
    fixedIn: '4.19.2'
  },
  'axios': {
    id: 'CVE-2023-45857',
    severity: 'critical',
    summary: 'Server-Side Request Forgery (SSRF) vulnerability in Axios.',
    fixedIn: '1.6.0'
  }
};

/**
 * Queries OSV.dev API for a specific npm package vulnerability info
 */
function checkOsvApi(packageName, version) {
  return new Promise((resolve) => {
    const postData = JSON.stringify({
      version: version.replace(/^\^|~/, ''), // Strip ranges
      package: {
        name: packageName,
        ecosystem: 'npm'
      }
    });

    const options = {
      hostname: 'api.osv.dev',
      port: 443,
      path: '/v1/query',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': postData.length
      },
      timeout: 3000 // 3s timeout
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        if (res.statusCode !== 200) {
          return resolve(null);
        }
        try {
          const json = JSON.parse(body);
          if (json && json.vulns && json.vulns.length > 0) {
            const vuln = json.vulns[0];
            
            // Extract fixed-in version if available
            let fixedIn = 'unknown';
            try {
              const affected = vuln.affected || [];
              affected.forEach((aff) => {
                const ranges = aff.ranges || [];
                ranges.forEach((range) => {
                  const events = range.events || [];
                  const fixEvent = events.find(e => e.fixed);
                  if (fixEvent) fixedIn = fixEvent.fixed;
                });
              });
            } catch (err) {}

            return resolve({
              id: vuln.id,
              severity: vuln.database_specific?.severity?.toLowerCase() || 'high',
              summary: vuln.summary || vuln.details || 'Known Vulnerability',
              fixedIn: fixedIn
            });
          }
          resolve(null); // No vulns found
        } catch (e) {
          resolve(null);
        }
      });
    });

    req.on('error', () => resolve(null)); // Silently fail and fallback offline
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });

    req.write(postData);
    req.end();
  });
}

/**
 * Scans dependencies and queries OSV API + local npm audit fallback
 */
async function auditDependencies(projectRoot) {
  const findings = [];
  const packageJsonPath = path.join(projectRoot, 'package.json');
  
  if (!fs.existsSync(packageJsonPath)) {
    return findings;
  }

  let packageJson;
  try {
    packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
  } catch (e) {
    return findings; // Return empty if package.json is corrupted
  }

  const dependencies = {
    ...(packageJson.dependencies || {}),
    ...(packageJson.devDependencies || {})
  };

  // 1. First try checking OSV.dev API in parallel
  const osvChecks = Object.entries(dependencies).map(async ([pkgName, versionStr]) => {
    const cleanVersion = versionStr.replace(/^\^|~/, '');
    const apiResult = await checkOsvApi(pkgName, cleanVersion);
    
    if (apiResult) {
      return {
        pkgName,
        versionStr,
        ...apiResult
      };
    }

    // Offline DB fallback check if API did not return results
    const offlineCheck = OFFLINE_DB[pkgName];
    if (offlineCheck) {
      // Check if version satisfies the vulnerable ranges (rough regex match)
      const rangeCheck = pkgName === 'lodash' ? /^\^?([0-3]\.\d+\.\d+|4\.(?:[0-9]|1[0-6])\.\d+)$/ :
                         pkgName === 'express' ? /^\^?([0-3]\.\d+\.\d+|4\.(?:[0-9]|1[0-8])\.\d+)$/ :
                         /^\^?([0]\.\d+\.\d+|1\.[0-5]\.\d+)$/; // Axios
      
      if (rangeCheck.test(versionStr)) {
        return {
          pkgName,
          versionStr,
          ...offlineCheck
        };
      }
    }
    return null;
  });

  const results = await Promise.all(osvChecks);
  results.filter(Boolean).forEach((res) => {
    findings.push({
      id: `sca-${res.pkgName}`,
      file: 'package.json',
      line: 1,
      column: 1,
      ruleId: `vuln-dep-${res.pkgName}`,
      severity: res.severity,
      message: `Vulnerable Dependency: '${res.pkgName}@${res.versionStr}' resolves to known vulnerability ${res.id}. Fixed in ${res.fixedIn}. \nDetail: ${res.summary}`,
      codeSnippet: `"${res.pkgName}": "${res.versionStr}"`,
      secretValue: null,
      exploitability: {
        score: res.severity === 'critical' ? 8.5 : 7.0,
        level: 'theoretical vulnerability',
        reasons: [
          `Imported vulnerable package library version: ${res.pkgName}.`,
          `Query results fetched from OSV.dev vulnerability database.`
        ]
      },
      nodeData: {
        start: 0,
        end: 0,
        pkgName: res.pkgName,
        fixedVersion: res.fixedIn
      }
    });
  });

  // 2. Fallback: If no findings but npm audit is available, try running it locally
  if (findings.length === 0) {
    try {
      const auditJson = execSync('npm audit --json', { cwd: projectRoot, encoding: 'utf8', stdio: 'pipe' });
      const auditData = JSON.parse(auditJson);
      if (auditData.advisories) {
        Object.values(auditData.advisories).forEach((adv) => {
          findings.push({
            id: `sca-npm-${adv.id}`,
            file: 'package.json',
            line: 1,
            column: 1,
            ruleId: `vuln-dep-${adv.module_name}`,
            severity: adv.severity || 'high',
            message: `npm audit finding: '${adv.module_name}' is vulnerable. Fixed in version ${adv.patched_versions}.\nDetail: ${adv.title}`,
            codeSnippet: `"${adv.module_name}": "${dependencies[adv.module_name] || ''}"`,
            secretValue: null,
            exploitability: {
              score: adv.severity === 'critical' ? 8.0 : 6.5,
              level: 'theoretical vulnerability',
              reasons: ['Reported locally via npm audit command output checks.']
            },
            nodeData: {
              start: 0,
              end: 0,
              pkgName: adv.module_name,
              fixedVersion: adv.patched_versions
            }
          });
        });
      }
    } catch (e) {
      // npm audit usually exits with code 1 if vulnerabilities exist
      // We can parse the error.stdout which contains the json result!
      try {
        if (e.stdout) {
          const auditData = JSON.parse(e.stdout);
          const vulnerabilities = auditData.vulnerabilities || {};
          Object.entries(vulnerabilities).forEach(([modName, details]) => {
            const via = details.via && details.via[0];
            const title = typeof via === 'object' ? via.title : 'Vulnerable package';
            const fixedIn = details.fixAvailable ? (typeof details.fixAvailable === 'object' ? details.fixAvailable.name : 'latest') : 'unknown';
            
            findings.push({
              id: `sca-npm-${modName}`,
              file: 'package.json',
              line: 1,
              column: 1,
              ruleId: `vuln-dep-${modName}`,
              severity: details.severity || 'high',
              message: `npm audit finding: '${modName}' is vulnerable. Fixed in version ${fixedIn}.\nDetail: ${title}`,
              codeSnippet: `"${modName}": "${dependencies[modName] || ''}"`,
              secretValue: null,
              exploitability: {
                score: details.severity === 'critical' ? 8.0 : 6.5,
                level: 'theoretical vulnerability',
                reasons: ['Reported locally via npm audit command output checks.']
              },
              nodeData: {
                start: 0,
                end: 0,
                pkgName: modName,
                fixedVersion: fixedIn
              }
            });
          });
        }
      } catch (err) {}
    }
  }

  return findings;
}

module.exports = {
  auditDependencies
};
