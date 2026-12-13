// Audit CSV text — exports, fixtures, pasted samples — for the shapes that
// become formula injection on spreadsheet import: cells opening with =,
// +, -, @, DDE/auto-execution strings, HYPERLINK lures, external workbook
// references, pipe-led cells, and structurally unbalanced quoting.
//
// It reads text with line-scoped regexes — no spreadsheet engine runs, no
// formula is evaluated, no link is fetched. A comment marker or an exempt
// tag suppresses the finding. The README says so plainly: a clean report
// means "no obvious injection shape", not "importing is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /csvcheck:ignore|intentional|exempt/i.test(line);

const unbalancedQuotes = (line) => {
  const m = line.match(/"/g);
  return m !== null && m.length % 2 === 1;
};

export const RULES = [
  {
    id: "C001",
    severity: "high",
    title: "Formula cell (starts with =)",
    test(ctx) {
      const lines = linesWith(ctx.text, /(^|,)\s*=/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Prefix with a single quote ('=...) or strip the leading =; spreadsheet apps execute = cells on import.",
  },
  {
    id: "C002",
    severity: "high",
    title: "DDE / command-execution string",
    test(ctx) {
      const lines = linesWith(ctx.text, /\bDDE\b|\bcmd\b\s*\|/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Reject DDE and cmd|-style payloads outright; they break out of the cell into process execution on legacy importers.",
  },
  {
    id: "C003",
    severity: "high",
    title: "Trigger-character cell (+, -, @)",
    test(ctx) {
      const lines = linesWith(ctx.text, /(^|,)\s*[@+-][\w"'(]/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Quote or neutralize leading + - @; Excel-family apps treat them as formula introducers exactly like =.",
  },
  {
    id: "C004",
    severity: "medium",
    title: "Pipe-led cell",
    test(ctx) {
      const lines = linesWith(ctx.text, /(^|,)\s*\|/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Escape leading pipes; some importers chain | cells into shell-adjacent handlers.",
  },
  {
    id: "C005",
    severity: "medium",
    title: "Unbalanced quoting on the line",
    test(ctx) {
      const hits = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        try {
          if (unbalancedQuotes(line) && !commentLine(line)) hits.push(i + 1);
        } catch { /* ignore */ }
      });
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")} (odd quote count)` : null;
    },
    fix: "Balance or escape the quotes; an unbalanced quote swallows the delimiter and merges attacker text into one cell.",
  },
  {
    id: "C006",
    severity: "medium",
    title: "HYPERLINK lure",
    test(ctx) {
      const lines = linesWith(ctx.text, /HYPERLINK\s*\(/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Defang HYPERLINK(...) cells to plain text; the label hides the target until click-through.",
  },
  {
    id: "C007",
    severity: "low",
    title: "External workbook reference",
    test(ctx) {
      const lines = linesWith(ctx.text, /\[[^\]]*\.(xls|xlsx|csv)[^\]]*\]|![A-Z]+\d+/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Inline the value; external [book]refs and !cell pointers phone home or pull attacker-hosted data on recalc.",
  },
  {
    id: "C008",
    severity: "low",
    title: "Example marker suggests fixture, not live import",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (CSV|PAYLOAD)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "csvcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `csvcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
