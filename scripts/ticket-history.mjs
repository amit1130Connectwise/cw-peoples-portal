import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const LEDGER_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "data", "ticket-ledger.json");

function normalizeVersions(versions) {
  return [...new Set((versions || []).map((v) => String(v).trim()).filter(Boolean))].sort();
}

export function loadLedger() {
  try {
    return JSON.parse(readFileSync(LEDGER_PATH, "utf8"));
  } catch {
    return {};
  }
}

export function saveLedger(ledger) {
  mkdirSync(dirname(LEDGER_PATH), { recursive: true });
  writeFileSync(LEDGER_PATH, `${JSON.stringify(ledger, null, 2)}\n`);
}

export function rememberTicket(ledger, orgSlug, groupKey, jiraKey, fixedVersions, opts = {}) {
  if (!ledger[orgSlug]) ledger[orgSlug] = {};
  ledger[orgSlug][groupKey] = {
    jiraKey,
    fixedVersions: normalizeVersions(fixedVersions),
    baselineOnly: Boolean(opts.baselineOnly),
    updatedAt: new Date().toISOString()
  };
}

export function decidePriorTicket(prior, fixedVersions) {
  if (!prior || !prior.jiraKey) return { action: "create" };
  const next = normalizeVersions(fixedVersions);
  const prev = normalizeVersions(prior.fixedVersions);
  if (next.length && prev.length && next.join("|") !== prev.join("|") && !prior.baselineOnly) {
    return { action: "create", baseline: prev };
  }
  return {
    action: "skip",
    reason: "local ledger",
    baseline: prev.length ? prev : next
  };
}

const JIRA_PRIORITY_BY_SEVERITY = {
  critical: "1",
  high: "2",
  medium: "3",
  low: "4"
};

export function jiraPriority(highestSeverity) {
  const key = String(highestSeverity || "medium").toLowerCase();
  return { id: JIRA_PRIORITY_BY_SEVERITY[key] || "3" };
}

export function severityLabel(highestSeverity) {
  const key = String(highestSeverity || "medium").toLowerCase();
  if (key === "critical") return "Critical";
  if (key === "high") return "High";
  if (key === "medium") return "Medium";
  return "Low";
}

export function ticketSummary(group, issue) {
  const pkg = group.packageName || issue.snykIssueId || "package";
  const cve = (issue.cve || [])[0] || issue.snykIssueId || "";
  return `[Snyk] ${pkg} — ${group.highestSeverity}${cve ? ` (${cve})` : ""}`.slice(0, 255);
}

export function exploitableValue(issues) {
  for (const issue of issues) {
    const maturity = String(issue.exploitMaturity || "").toLowerCase();
    if (
      maturity.includes("mature")
      || maturity.includes("proof-of-concept")
      || maturity.includes("functional")
    ) {
      return "Yes";
    }
  }
  return "No";
}