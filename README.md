# IDOR CVE Trend Analysis

This document summarizes the methodology used to measure the evolution of publicly disclosed **Insecure Direct Object Reference (IDOR)** vulnerabilities over time.

The analysis was performed using the public dataset downloadable from https://www.cve.org/, which provides a searchable catalog of publicly disclosed cybersecurity vulnerabilities. The analysis was carried out on **Dec 14, 2026**: at that date, the dataset included **426.436** publicly disclosed CVEs (records in `PUBLISHED` state; 19.511 `REJECTED` records were excluded), of which **4.239** were identified as IDOR-related.

## Methodology

For each CVE records, we considered its relation to IDOR when the available textual content matched (alternatively):
- the field 'Insecure Direct Object Reference'
- the field 'IDOR', 
- the field 'CWE-639' (this refers to the Common Weakness Enumeration associated to IDOR)

Matching is case-insensitive and on whole words only (e.g. "corridor" or "midori" are not counted). It is applied to the CVE title, its descriptions, and the problem types (CWE) of both the CNA and the ADP containers (e.g. CWE added by CISA Vulnrichment). Only `PUBLISHED` records are counted (`REJECTED` ones are ignored).

Each CVE is assigned to the year of its publication date (`datePublished`). Severity is the average CVSS base score, using for each CVE the first available version in the order v3.1, v3.0, v4.0, v2.0 (CNA first, then ADP). Years without any scored CVE are omitted from the severity series.

To account for the overall growth of the CVE dataset, we also report the yearly **IDOR share**: the number of IDOR-related CVEs divided by the number of all CVEs published in the same year.


## Results

The figure below shows, for each year, the number of IDOR-related CVEs and their average severity (top), and their share over all CVEs published in the same year (bottom).

![image](./assets/img.png)

| Year | All CVEs | IDOR CVEs | IDOR share |
|------|---------:|----------:|-----------:|
| 2020 | 18.363 | 32 | 0.17% |
| 2021 | 20.177 | 65 | 0.32% |
| 2022 | 24.999 | 126 | 0.50% |
| 2023 | 28.847 | 167 | 0.58% |
| 2024 | 39.924 | 316 | 0.79% |
| 2025 | 48.150 | 461 | 0.96% |
| 2026* | 117.559 | 3.029 | 2.58% |

\* Partial year (data up to Dec 14, 2026).

The absolute number of IDOR-related CVEs grew about 6.6x from 2025 to 2026. Part of this growth reflects the overall increase in published CVEs (about 2.4x in the same period): normalized over all CVEs, the IDOR share grew about 2.7x, continuing a steady upward trend since 2020. In 2026, a large part of the IDOR-related CVEs was published by two CNAs (VulnCheck: 814, GitHub: 681), and about 60% of them were identified only through the CWE-639 classification, so the figures also depend on how CNAs classify authorization flaws.


## Replication

Requirements: Node.js 18 or later. No LaTeX installation is needed: the figure is compiled with TeX in WebAssembly ([node-tikzjax](https://www.npmjs.com/package/node-tikzjax)) and converted to PNG with [resvg](https://www.npmjs.com/package/@resvg/resvg-js).

Steps to replicate this experiment:
1. Download the CVE dataset from the specified source, extract the “cves” subfolder, and place it in the root directory of this project
2. Run:

```bash
npm install && npm start
```

The script prints the totals and a per-year table, and regenerates `assets/img.png` together with its LaTeX source `assets/img.tex`.

Note that the CVE dataset is updated continuously: running the analysis on a more recent download will give different numbers from the ones reported above.
