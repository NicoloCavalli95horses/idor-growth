//=========================
// Import
//=========================
import { readdir } from 'fs/promises';
import { readFile } from 'fs/promises';
import path from 'path';



//=========================
// Const
//=========================
const baseDir = '../cves';
const report = {};
let totCVE = 0;
let totIDOR = 0;


//=========================
// Functions
//=========================
function isRelevant(str) {
  return str.includes("cwe-639")
    || str.includes("insecure direct object reference")
    || str.includes("idor");
}



async function walkJsonFiles(dir, fn) {
  const entries = await readdir(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      await walkJsonFiles(fullPath, fn);
    }

    if (entry.isFile() && entry.name.endsWith('.json')) {
      await processJsonFile(fullPath, fn);
    }
  }
}



function processJsonFile(filePath, fn) {
  return new Promise(async (resolve, reject) => {
    try {
      const raw = await readFile(filePath, 'utf-8');
      const json = JSON.parse(raw);

      fn(json, filePath);

      resolve();
    } catch (err) {
      reject(err);
    }
  });
}



function findKeyValue(obj, targetKey) {
  const stack = [obj];

  while (stack.length > 0) {
    const current = stack.pop();

    if (current && typeof current === 'object') {
      for (const key in current) {
        if (key === targetKey) {
          return current[key];
        }

        const value = current[key];

        if (value && typeof value === 'object') {
          stack.push(value);
        }
      }
    }
  }

  return undefined;
}



function getSeverity(cna, adp) {
  const key = "baseScore";

  function extractFromMetrics(metrics) {
    for (const item of metrics) {
      const value = findKeyValue(item, key);
      if (value) return value;
    }
    return undefined;
  }

  // 1. CNA
  const cnaSeverity = extractFromMetrics(cna?.metrics || []);
  if (cnaSeverity) { return cnaSeverity; }

  // 2. ADP
  for (const obj of adp || []) {
    const metrics = obj?.metrics;
    if (!metrics?.length) { continue; }

    const adpSeverity = extractFromMetrics(metrics);
    if (adpSeverity) { return adpSeverity; }
  }

  return undefined;
}



function handleCve(item) {
  totCVE++;
  let isIDOR = false;

  const cna = item?.containers?.cna;
  if (!cna) { return; }

  const adp = item?.containers?.adp;
  const severity = getSeverity(cna, adp);

  // 1. CVE title
  const title = cna?.title || "";
  isIDOR = isRelevant(title);

  // 2. CVE Description
  const descriptions = cna?.descriptions || [];
  const text = descriptions.map(d => d.value).join(" ").toLowerCase();
  isIDOR = isIDOR || isRelevant(text);

  // 3. problemTypes
  const problemTypes = cna?.problemTypes || [];
  for (const p of problemTypes) {
    for (const d of (p.descriptions || [])) {
      const val = (d.description || "").toLowerCase();
      isIDOR = isIDOR || isRelevant(val);
    }
  }

  if (!isIDOR) { return; }
  totIDOR++

  const id = item.cveMetadata?.cveId;
  const year = id?.split('-')[1];
  if (!year) { return; }

  if (!report[year]) {
    report[year] = {
      total: 0,
      severities: [],
      ids: [],
    };
  }

  report[year].total += 1;

  if (severity) {
    report[year].severities.push(severity);
  }

  if (id) {
    // report[year].ids.push(id);
  }
}



function calculateAvgSeverity() {
  for (const year of Object.keys(report)) {
    const severities = report[year].severities;

    const avg = severities.length > 0
      ? Number((severities.reduce((a, b) => a + b, 0) / severities.length).toFixed(2))
      : null;

    report[year].avgSeverity = avg;
    delete report[year].severities;
  }
}

// Returns the following string: "(2000,10) (2005,20) (2010,50) (2015,70) (2020,90) (2026,80)..."
function formatToTikzPicture(report) {
  let quantity = "";
  let severity = "";
  for (const [year, obj] of Object.entries(report)) {
    quantity += `(${year},${obj.total})`
    severity += `(${year},${obj.avgSeverity})`
  }
  console.log('quantity', quantity);
  console.log('severity', severity);
}



//=========================
// Main
//=========================
async function main() {
  await walkJsonFiles(baseDir, handleCve);
  calculateAvgSeverity();

  console.log('TOT CVE', totCVE);
  console.log('TOT IDOR', totIDOR);
  // console.log(report);

  formatToTikzPicture(report);
}

await main();