//=========================
// Import
//=========================
import { readdir, readFile, writeFile } from 'fs/promises';
import { createRequire } from 'module';
import path from 'path';
import tikzjax from 'node-tikzjax';
import { Resvg } from '@resvg/resvg-js';

// node-tikzjax is a CommonJS module: its default export is nested
const tex2svg = tikzjax.default ?? tikzjax;
const require = createRequire(import.meta.url);



//=========================
// Config
//=========================
const baseDir = './cves';

// Which year a CVE is assigned to:
//  - 'published': year of cveMetadata.datePublished (when the CVE was disclosed)
//  - 'id':        year in the CVE ID (CVE-YYYY-NNNN, i.e. when the ID was reserved)
const YEAR_SOURCE = 'published';

// CVSS versions, in order of preference. A single CVE is scored with the first
// version available, so that v2/v4 scores are only used when no v3 score exists.
const CVSS_PRIORITY = ['cvssV3_1', 'cvssV3_0', 'cvssV4_0', 'cvssV2_0'];

// Number of files read in parallel
const CONCURRENCY = 256;

// Rendered figure (referenced by README.md) and its LaTeX source
const OUTPUT_PNG = './assets/img.png';
const OUTPUT_TEX = './assets/img.tex';
const PNG_DPI = 300;

// Case-insensitive, whole-word match:
//  - avoids false positives such as "corridor", "midori", "idOrSlug", "bidorbuy"
//  - matches "IDOR"/"IDORs" regardless of case (also in titles)
const IDOR_REGEX = /\bcwe-639\b|\binsecure\s+direct\s+object\s+references?\b|\bidors?\b/i;



//=========================
// State
//=========================
const report = {};
const cvesByYear = {}; // all PUBLISHED CVEs per year (denominator of the IDOR share)
const stats = {
  files: 0,
  published: 0,
  rejected: 0,
  idor: 0,
  idorWithSeverity: 0,
  parseErrors: 0,
};



//=========================
// Functions
//=========================
function isRelevant(str) {
  return typeof str === 'string' && IDOR_REGEX.test(str);
}



async function collectCveFiles(dir, out = []) {
  const entries = await readdir(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      await collectCveFiles(fullPath, out);
    } else if (entry.isFile() && /^CVE-\d{4}-\d+\.json$/.test(entry.name)) {
      // Only CVE records: skips delta.json / deltaLog.json at the dataset root
      out.push(fullPath);
    }
  }

  return out;
}



async function processFiles(files, fn) {
  for (let i = 0; i < files.length; i += CONCURRENCY) {
    const batch = files.slice(i, i + CONCURRENCY);

    await Promise.all(batch.map(async (filePath) => {
      try {
        const json = JSON.parse(await readFile(filePath, 'utf-8'));
        fn(json);
      } catch (err) {
        stats.parseErrors++;
        console.error(`Error processing ${filePath}: ${err.message}`);
      }
    }));
  }
}



function getProblemTypeStrings(container) {
  return (container?.problemTypes || [])
    .flatMap(p => p?.descriptions || [])
    .flatMap(d => [d?.description, d?.cweId]);
}



function getSeverity(cna, adp) {
  const containers = [cna, ...(adp || [])];

  for (const version of CVSS_PRIORITY) {
    // CNA first, then ADP (e.g. CISA Vulnrichment)
    for (const container of containers) {
      for (const metric of container?.metrics || []) {
        const score = Number(metric?.[version]?.baseScore);
        if (Number.isFinite(score)) { return score; }
      }
    }
  }

  return undefined;
}



function getYear(item) {
  if (YEAR_SOURCE === 'published') {
    const date = item.cveMetadata?.datePublished;
    if (date) { return date.slice(0, 4); }
  }
  // Fallback (or YEAR_SOURCE === 'id')
  return item.cveMetadata?.cveId?.split('-')[1];
}



function handleCve(item) {
  stats.files++;

  const state = item?.cveMetadata?.state;
  if (state === 'REJECTED') { stats.rejected++; return; }
  if (state !== 'PUBLISHED') { return; }
  stats.published++;

  const year = getYear(item);
  if (!year) { return; }
  cvesByYear[year] = (cvesByYear[year] || 0) + 1;

  const cna = item?.containers?.cna;
  if (!cna) { return; }
  const adp = item?.containers?.adp || [];

  const texts = [
    cna.title,                                   // 1. CVE title
    ...(cna.descriptions || []).map(d => d?.value), // 2. CVE description
    ...getProblemTypeStrings(cna),               // 3. CNA problemTypes (CWE)
    ...adp.flatMap(getProblemTypeStrings),       // 4. ADP problemTypes (e.g. CWE added by CISA)
  ];

  if (!texts.some(isRelevant)) { return; }

  stats.idor++;

  if (!report[year]) {
    report[year] = { total: 0, severities: [] };
  }
  report[year].total += 1;

  const severity = getSeverity(cna, adp);
  if (severity !== undefined) {
    stats.idorWithSeverity++;
    report[year].severities.push(severity);
  }
}



function calculateYearlyStats() {
  for (const year of Object.keys(report)) {
    const severities = report[year].severities;

    // Share of IDOR CVEs over all CVEs published in the same year (%)
    report[year].cves = cvesByYear[year];
    report[year].share = Number((report[year].total / cvesByYear[year] * 100).toFixed(2));

    report[year].scored = severities.length;
    report[year].avgSeverity = severities.length > 0
      ? Number((severities.reduce((a, b) => a + b, 0) / severities.length).toFixed(2))
      : null; // no data: the point is omitted from the plot instead of drawn at 0

    delete report[year].severities;
  }
}



function niceCeil(value) {
  if (value <= 0) { return 10; }
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const step = magnitude / 2;
  return Math.ceil((value * 1.05) / step) * step;
}



// Returns a full (standalone) LaTeX document with the figure
function formatToLatex(report) {
  const years = Object.keys(report).map(Number).sort((a, b) => a - b);

  const frequency = years
    .map(y => `(${y},${report[y].total})`)
    .join('');
  const severity = years
    .filter(y => report[y].avgSeverity !== null)
    .map(y => `(${y},${report[y].avgSeverity})`)
    .join('');
  const share = years
    .map(y => `(${y},${report[y].share})`)
    .join('');

  const xmin = years[0];
  const xmax = years[years.length - 1];
  const ymax = niceCeil(Math.max(...years.map(y => report[y].total)));
  const shareMax = niceCeil(Math.max(...years.map(y => report[y].share)));
  const width = '12cm';

  return String.raw`\documentclass[border=6pt]{standalone}
\usepackage{pgfplots}
\pgfplotsset{compat=1.16}
\begin{document}
\begin{tikzpicture}
% TOP PANEL: absolute frequency (left axis) and average severity (right axis)
\begin{axis}[
    name=main,
    width=${width},
    height=6cm,
    tick align=inside,
    xmin=${xmin},
    xmax=${xmax},
    ymin=0,
    ymax=${ymax},
    ylabel={Frequency},
    ylabel style={yshift=-4pt, font=\small\bfseries},
    yticklabel style={xshift=-2pt, font=\small},
    xticklabel style={/pgf/number format/1000 sep=, font=\small, yshift=-4pt}
]
\addplot[color=blue, mark=o, thick] coordinates {
% FREQUENCY
${frequency}
};
\end{axis}

\begin{axis}[
    width=${width},
    height=6cm,
    xmin=${xmin},
    xmax=${xmax},
    ymin=0,
    ymax=10,
    ylabel={Severity},
    ylabel style={yshift=4pt, font=\small\bfseries},
    axis y line*=right,
    axis x line=none,
    tick align=inside,
    yticklabel style={xshift=4pt, font=\small},
    legend style={
      at={(0.03,0.95)},
      anchor=north west,
      draw=none,
      fill=none,
      font=\small,
      legend cell align=left,
    }
]
% Legend entries are assigned in order: the blue image (frequency plot of the
% first axis) must be added before the red plot of this axis
\addlegendimage{blue, mark=o, thick}
\addlegendentry{Abs. Frequency}
\addplot[color=red, mark=square, thick] coordinates {
% SEVERITY (avg. CVSS base score)
${severity}
};
\addlegendentry{Avg. Severity}
\end{axis}

% BOTTOM PANEL: share of IDOR CVEs over all CVEs published in the same year
\begin{axis}[
    at={(main.south west)},
    anchor=north west,
    yshift=-0.9cm,
    width=${width},
    height=4.5cm,
    tick align=inside,
    xmin=${xmin},
    xmax=${xmax},
    ymin=0,
    ymax=${shareMax},
    xlabel={Year},
    xlabel style={font=\small\bfseries},
    ylabel={IDOR share (\%)},
    ylabel style={yshift=-4pt, font=\small\bfseries},
    yticklabel style={xshift=-2pt, font=\small},
    xticklabel style={/pgf/number format/1000 sep=, font=\small, yshift=-4pt},
    legend style={
      at={(0.03,0.92)},
      anchor=north west,
      draw=none,
      fill=none,
      font=\small,
      legend cell align=left,
    }
]
\addplot[color=teal!70!black, mark=triangle, thick] coordinates {
% SHARE (% of IDOR CVEs over all CVEs of the year)
${share}
};
\addlegendentry{IDOR / all CVEs}
\end{axis}
\end{tikzpicture}
\end{document}`;
}



function printSummary() {
  console.log('TOT CVE', stats.published);
  console.log('TOT IDOR', stats.idor);
  console.log(
    `(files: ${stats.files}, rejected: ${stats.rejected}, parse errors: ${stats.parseErrors}, ` +
    `IDOR with CVSS score: ${stats.idorWithSeverity}, year source: ${YEAR_SOURCE})`
  );

  console.log();
  console.table(Object.fromEntries(
    Object.entries(report).map(([year, r]) => [year, {
      CVE: r.cves,
      IDOR: r.total,
      'IDOR %': r.share,
      'with CVSS': r.scored,
      'avg CVSS': r.avgSeverity ?? '-',
    }])
  ));
}



// Compiles the LaTeX document with TeX in WebAssembly (node-tikzjax) and converts
// the resulting SVG to PNG (resvg): no system-wide TeX installation is needed.
async function renderPng(tex) {
  await writeFile(OUTPUT_TEX, tex + '\n');

  try {
    // node-tikzjax provides its own preamble (standalone class): pass only the body
    const body = tex.slice(tex.indexOf('\\begin{document}'));
    const svg = await tex2svg(body, {
      texPackages: { pgfplots: '' },
      addToPreamble: '\\pgfplotsset{compat=1.16}',
    });

    // Computer Modern fonts (BaKoMa TTF) shipped with node-tikzjax
    const fontDir = path.join(path.dirname(require.resolve('node-tikzjax/package.json')), 'css/bakoma/ttf');
    const fontFiles = (await readdir(fontDir)).map(f => path.join(fontDir, f));

    const png = new Resvg(svg, {
      fitTo: { mode: 'zoom', value: PNG_DPI / 72 }, // SVG units are TeX points (1/72 in)
      background: 'white',
      font: { fontFiles, loadSystemFonts: false },
    }).render().asPng();

    await writeFile(OUTPUT_PNG, png);
    console.log(`\nFigure written to ${OUTPUT_PNG} (source: ${OUTPUT_TEX})`);
  } catch (err) {
    console.error(`\nCould not render ${OUTPUT_PNG}: ${err.message}. LaTeX source kept in ${OUTPUT_TEX}.`);
    process.exitCode = 1;
  }
}



//=========================
// Main
//=========================
async function main() {
  const files = await collectCveFiles(baseDir);
  await processFiles(files, handleCve);
  calculateYearlyStats();

  printSummary();

  await renderPng(formatToLatex(report));
}

await main();
