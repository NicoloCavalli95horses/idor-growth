# IDOR CVE Trend Analysis

This document summarizes the methodology used to measure the evolution of publicly disclosed **Insecure Direct Object Reference (IDOR)** vulnerabilities over time.

The analysis was performed using the public dataset downloadable from https://www.cve.org/, which provides a searchable catalog of publicly disclosed cybersecurity vulnerabilities. At the time of this analysis (Jun 26, 2026), the dataset included 361.123 publicly disclosed CVEs.

## Methodology

For each CVE records, we considered its relation to IDOR when the available textual content matched (alternatively):
- the field 'Insecure Direct Object Reference'
- the field 'IDOR', 
- the field 'CWE-639' (this refers to the Common Weakness Enumeration associated to IDOR)


## Results

The following figures show the number of IDOR-related CVEs identified for each year.

![image](./assets/img.png)


## Replication

Steps to replicate this experiment:
- Download the CVE dataset from the specified source, extract the “cves” subfolder, and place it in the root directory of this project
- Run the Node script using the command `node index.js`
- Replace the frequency and severity data used in the following LaTeX code with the new data obtained

```latex
\begin{tikzpicture}[trim axis left, trim axis right]
\begin{axis}[
    width=\columnwidth,
    tick align=inside,
    height=6cm,
    xmin=2000,
    xmax=2026,
    ymin=0,
    ymax=500,
    xlabel={Year},
    xlabel style={
    font=\small\bfseries
    },
    ylabel={Frequency},
    ylabel style={
      yshift=-4pt,
      font=\small\bfseries,
    },
    yticklabel style={
      xshift=-2pt,
      font=\small
    },
    xticklabel style={
      /pgf/number format/1000 sep=,
      font=\small,
      yshift=-4pt
    }
]

\addplot[
    color=blue,
    mark=o,
    thick
] coordinates {


% FREQUENCY 
(2005,1)(2010,2)(2012,1)(2014,3)(2015,1)(2016,2)(2017,9)(2018,16)(2019,23)(2020,35)(2021,68)(2022,113)(2023,176)(2024,293)(2025,366)(2026,495)
};

\end{axis}

\begin{axis}[
    width=\columnwidth,
    height=6cm,
    xlabel={Year},
    xmin=2000,
    xmax=2026,
    ylabel={Severity},
    ylabel style={
      yshift=4pt,
      font=\small\bfseries
    },
    ymin=0,
    ymax=10,
    axis y line*=right,
    axis x line=none,
    tick align=inside,
    yticklabel style={
      xshift=4pt,
      font=\small
    },
    xticklabel style={
      /pgf/number format/1000 sep=,
      font=\small
    },
    legend style={
      at={(0.03,0.95)},
      anchor=north west,
      draw=none,
      fill=none,
      font=\small,
      legend cell align=left,
    }
]

\addplot[
    color=red,
    mark=square,
    thick
] coordinates {

% SEVERITY
(2005,0)(2010,0)(2012,0)(2014,0)(2015,0)(2016,0)(2017,9.3)(2018,7.37)(2019,6.8)(2020,6.53)(2021,6.74)(2022,6.53)(2023,6.59)(2024,6.09)(2025,6.49)(2026,6.58)

};

\addlegendimage{blue, mark=o, thick}
\addlegendentry{Avg. Severity}
\addlegendimage{red, mark=square, thick}
\addlegendentry{Abs. Frequency}
\end{axis}

\end{tikzpicture}

```