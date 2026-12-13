import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `name,age,city
siddharth,21,lucknow`;

test("a plain table produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("C001 flags formula cells", () => {
  assert.equal(hit(`name,total\nx,=SUM(A1:A2)`, "C001"), 1);
  assert.equal(hit(clean(), "C001"), 0);
});

test("C002 flags DDE strings", () => {
  assert.equal(hit(`a,=DDE("cmd";"/c calc";"!A0")`, "C002"), 1);
  assert.equal(hit(clean(), "C002"), 0);
});

test("C003 flags trigger characters", () => {
  assert.equal(hit(`name,phone\nx,@malicious`, "C003"), 1);
  assert.equal(hit(clean(), "C003"), 0);
});

test("C004 flags pipe-led cells", () => {
  assert.equal(hit(`a,|calc x`, "C004"), 1);
  assert.equal(hit(clean(), "C004"), 0);
});

test("C005 flags unbalanced quotes", () => {
  assert.equal(hit(`a,"b,c`, "C005"), 1);
  assert.equal(hit(clean(), "C005"), 0);
});

test("C006 flags HYPERLINK lures", () => {
  assert.equal(hit(`a,=HYPERLINK("http://evil","click")`, "C006"), 1);
  assert.equal(hit(clean(), "C006"), 0);
});

test("C007 flags external workbook refs", () => {
  assert.equal(hit(`a,=[1]external.xls!A1`, "C007"), 1);
  assert.equal(hit(clean(), "C007"), 0);
});

test("C008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "C008"), 1);
  assert.equal(hit(clean(), "C008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# =SUM(A1:A2),x`, "C001"), 0);
  assert.equal(hit(`// @malicious,x`, "C003"), 0);
});

test("one file can raise several findings", () => {
  const bad = `a,=HYPERLINK("http://evil","click")\nb,|calc x\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("C001"));
  assert.ok(rules.includes("C006"));
  assert.ok(rules.includes("C008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`a,=SUM(A1:A2)`));
  assert.match(text, /C001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["C001", "C002", "C003", "C004", "C005", "C006", "C007", "C008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
