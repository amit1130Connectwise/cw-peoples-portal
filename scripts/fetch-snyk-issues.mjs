#!/usr/bin/env node
/**
 * Collect open Critical, High, and Medium findings of every issue type
 * from the Snyk REST Issues API and group them by ecosystem + package.
 * Prints JSON to stdout.
 * Never prints SNYK_API_TOKEN.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decidePriorTicket, exploitableValue, jiraPriority, loadLedger, rememberTicket, saveLedger, severityLabel, ticketSummary } from "./ticket-history.mjs";

const API_BASE = "https://api.snyk.io";
const VERSION = process.env.SNYK_REST_VERSION || "2024-10-15";

const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, low: 0 };

function fail(code, message) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

process.on("unhandledRejection", (err) => {
  const tokenValue = process.env.SNYK_API_TOKEN || "";
  if (err && err.exitCode) fail(err.exitCode, redact(err.message, tokenValue));
  fail(1, redact(err && err.message ? err.message : err, tokenValue));
});

function redact(text, token) {
  const raw = String(text ?? "");
  if (!token) return raw;
  return raw.split(token).join("[redacted]");
}

function readRequired(name, ask) {
  const value = (process.env[name] || "").trim();
  if (!value) fail(2, ask);
  return value;
}

function userEnvironmentValue(name) {
  const fromProcess = (process.env[name] || "").trim();
  if (fromProcess) return fromProcess;
  if (process.platform !== "win32") return "";
  const result = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", `[Environment]::GetEnvironmentVariable('${name}','User')`],
    { encoding: "utf8" }
  );
  return (result.stdout || "").trim();
}

function tokenForOrg(orgSlug) {
  const nameByOrg = {
    "bmm-customerportal": "SNYK_API_TOKEN_PORTAL",
    "platform-wizard_asio": "SNYK_API_TOKEN_PSA"
  };
  const specificName = nameByOrg[orgSlug];
  const specific = specificName ? userEnvironmentValue(specificName) : "";
  if (specific) return specific;
  const shared = userEnvironmentValue("SNYK_API_TOKEN");
  if (shared) return shared;
  const expected = specificName || "SNYK_API_TOKEN";
  fail(2, `Missing ${expected}. Set it in the user environment. Do not paste it into chat.`);
}

function windowsRootBundleFresh(pemPath) {
  try {
    const info = statSync(pemPath);
    return info.size > 0 && Date.now() - info.mtimeMs < 24 * 60 * 60 * 1000;
  } catch {
    return false;
  }
}

function trustWindowsRoots() {
  if (process.platform !== "win32" || process.env.SNYK_WINDOWS_CA_READY === "1") return;
  const pemPath = join(tmpdir(), "snyk-vuln-tickets-windows-roots.pem");
  const extraCa = process.env.NODE_EXTRA_CA_CERTS || "";
  const canReuse = windowsRootBundleFresh(pemPath) && !extraCa;
  if (!canReuse) {
    const script = `
$ErrorActionPreference = 'Stop'
$paths = @('Cert:\\LocalMachine\\Root','Cert:\\CurrentUser\\Root')
$lines = New-Object System.Collections.Generic.List[string]
foreach ($path in $paths) {
  if (-not (Test-Path -LiteralPath $path)) { continue }
  Get-ChildItem -LiteralPath $path | ForEach-Object {
    $lines.Add('-----BEGIN CERTIFICATE-----')
    $lines.Add([Convert]::ToBase64String($_.RawData, 'InsertLineBreaks'))
    $lines.Add('-----END CERTIFICATE-----')
  }
}
if ($env:SNYK_EXTRA_CA_FILE -and (Test-Path -LiteralPath $env:SNYK_EXTRA_CA_FILE)) {
  $lines.Add([IO.File]::ReadAllText($env:SNYK_EXTRA_CA_FILE))
}
if ($lines.Count -eq 0) { throw 'Windows root store was empty' }
[IO.File]::WriteAllText($env:SNYK_CA_OUT, (($lines -join [Environment]::NewLine) + [Environment]::NewLine))
`;
    const encoded = Buffer.from(script, "utf16le").toString("base64");
    const exported = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
      env: {
        ...process.env,
        SNYK_CA_OUT: pemPath,
        SNYK_EXTRA_CA_FILE: extraCa && extraCa !== pemPath ? extraCa : ""
      },
      encoding: "utf8"
    });
    if (exported.status !== 0) {
      const detail = redact(exported.stderr || exported.stdout || "certificate export failed", process.env.SNYK_API_TOKEN || "");
      fail(1, `Could not load the Windows root store for Snyk TLS. ${detail}`);
    }
  }
  const child = spawnSync(process.execPath, process.argv.slice(1), {
    stdio: "inherit",
    env: {
      ...process.env,
      SNYK_WINDOWS_CA_READY: "1",
      NODE_EXTRA_CA_CERTS: pemPath
    }
  });
  process.exit(child.status == null ? 1 : child.status);
}

trustWindowsRoots();

function authHeader(token) {
  if (/^(token|bearer)\s+/i.test(token)) return token;
  // Personal access tokens and API tokens use the token scheme, including snyk_ values.
  // An OAuth access token that already includes a Bearer prefix is returned above.
  return `token ${token}`;
}

class ApiError extends Error {
  constructor(status, message, exitCode) {
    super(message);
    this.status = status;
    this.exitCode = exitCode;
  }
}

function classifyStatus(status) {
  if (status === 401 || status === 403) return 1;
  if (status === 404 || status >= 500) return 3;
  return 1;
}

function snykErrorDetail(text, token) {
  try {
    const body = JSON.parse(text);
    const details = (body.errors || [])
      .map((item) => item.detail || item.details || item.title || "")
      .filter(Boolean)
      .join("; ");
    return redact(details, token).slice(0, 400);
  } catch {
    return "";
  }
}

function transportError(err, token) {
  const code = (err && err.cause && err.cause.code) || "";
  const certificateRejected = code === "SELF_SIGNED_CERT_IN_CHAIN"
    || code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
    || code === "DEPTH_ZERO_SELF_SIGNED_CERT"
    || code === "CERT_HAS_EXPIRED";
  if (certificateRejected) {
    return new ApiError(
      0,
      `Snyk TLS certificate was rejected (${code}). Windows root CAs were already loaded. Do not treat this as an API outage.`,
      1
    );
  }
  return new ApiError(0, `Snyk REST Issues API unavailable: ${redact(err.message, token)}`, 3);
}

async function getJson(url, token) {
  let res;
  try {
    res = await fetch(url, {
      headers: {
        Authorization: authHeader(token),
        Accept: "application/vnd.api+json"
      }
    });
  } catch (err) {
    throw transportError(err, token);
  }
  const text = await res.text();
  if (!res.ok) {
    const path = (() => {
      try { return new URL(url).pathname; } catch { return "request"; }
    })();
    const exitCode = classifyStatus(res.status);
    const detail = snykErrorDetail(text, token);
    const hint = exitCode === 1 && (res.status === 401 || res.status === 403)
      ? "Snyk API rejected the token. Set SNYK_API_TOKEN in the user environment. Do not paste it into chat."
      : exitCode === 3
        ? "Snyk REST Issues API unavailable."
        : `Snyk REST request failed (${res.status} ${path}).${detail ? ` ${detail}` : ""}`;
    throw new ApiError(res.status, hint, exitCode);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new ApiError(0, `Snyk REST Issues API unavailable: ${redact(err.message, token)}`, 3);
  }
}

async function paginate(firstUrl, token) {
  const rows = [];
  let url = firstUrl;
  let pages = 0;
  while (url) {
    pages += 1;
    if (pages > 200) throw new ApiError(0, "Snyk REST pagination exceeded 200 pages.", 1);
    const page = await getJson(url, token);
    rows.push(...(page.data || []));
    const next = page.links && page.links.next;
    if (!next) break;
    url = next.startsWith("http") ? next : `${API_BASE}${next}`;
  }
  return rows;
}

function packageFromPurl(purl) {
  const body = String(purl).replace(/^pkg:/i, "").split("?")[0];
  const at = body.lastIndexOf("@");
  const namePart = at > 0 ? body.slice(0, at) : body;
  const version = at > 0 ? decodeURIComponent(body.slice(at + 1)) : "";
  const slash = namePart.indexOf("/");
  if (slash < 0) return null;
  const name = decodeURIComponent(namePart.slice(slash + 1));
  if (!name) return null;
  return { name, version };
}

function unique(values) {
  return [...new Set(values.filter(Boolean))].sort();
}

function dateOnly(value) {
  if (!value || typeof value !== "string") return "";
  const match = value.match(/^\d{4}-\d{2}-\d{2}/);
  return match ? match[0] : "";
}

function collectPackages(node, found, depth) {
  if (!node || depth > 8) return;
  if (Array.isArray(node)) {
    for (const item of node) collectPackages(item, found, depth + 1);
    return;
  }
  if (typeof node !== "object") return;
  const named = node.package_name || node.packageName || (node.package && node.package.name);
  const version = node.package_version || node.packageVersion || (node.package && node.package.version) || "";
  if (typeof named === "string" && named) {
    found.packages.push({ name: named, version: typeof version === "string" ? version : "" });
  }
  if (typeof node.purl === "string") {
    found.purls.push(node.purl);
    const parsed = packageFromPurl(node.purl);
    if (parsed) found.packages.push(parsed);
  }
  for (const key of ["dependency_path", "dependencies", "introducedThrough", "from"]) {
    if (node[key]) collectPackages(node[key], found, depth + 1);
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "remedies" || key === "problems" || key === "severities") continue;
    if (value && typeof value === "object" && key !== "package") collectPackages(value, found, depth + 1);
  }
}

function collectFixes(node, fixes, depth) {
  if (!node || depth > 8) return;
  if (Array.isArray(node)) {
    for (const item of node) collectFixes(item, fixes, depth + 1);
    return;
  }
  if (typeof node !== "object") return;
  if (Array.isArray(node.fixed_in)) fixes.push(...node.fixed_in.map(String));
  if (typeof node.upgrade_package === "string") {
    fixes.push(...node.upgrade_package.split(",").map((part) => part.trim()));
  }
  for (const value of Object.values(node)) {
    if (value && typeof value === "object") collectFixes(value, fixes, depth + 1);
  }
}

function collectPaths(node, paths, trail, depth) {
  if (!node || depth > 8) return;
  if (Array.isArray(node)) {
    if (node.every((item) => typeof item === "string")) {
      if (node.length) paths.push(node.join(" > "));
      return;
    }
    for (const item of node) collectPaths(item, paths, trail, depth + 1);
    return;
  }
  if (typeof node !== "object") return;
  const name = node.package_name || node.packageName;
  const version = node.package_version || node.packageVersion;
  const nextTrail = name ? [...trail, version ? `${name}@${version}` : name] : trail;
  const children = node.dependencies || node.dependency_path || node.introducedThrough;
  if (name && !children) paths.push(nextTrail.join(" > "));
  if (children) collectPaths(children, paths, nextTrail, depth + 1);
  for (const [key, value] of Object.entries(node)) {
    if (["dependencies", "dependency_path", "introducedThrough", "remedies", "problems"].includes(key)) continue;
    if (value && typeof value === "object") collectPaths(value, paths, nextTrail, depth + 1);
  }
}

function snykIssueId(issue) {
  const problems = issue.attributes?.problems || [];
  const snykProblem = problems.find((problem) => typeof problem.id === "string" && problem.id.startsWith("SNYK-"));
  if (snykProblem) return snykProblem.id;
  if (typeof issue.attributes?.key === "string" && issue.attributes.key.startsWith("SNYK-")) return issue.attributes.key;
  return issue.attributes?.key || issue.id;
}

function identifiers(issue) {
  const cve = [];
  const cwe = [];
  for (const problem of issue.attributes?.problems || []) {
    const id = String(problem.id || "");
    const source = String(problem.source || "").toUpperCase();
    if (id.startsWith("CVE-") || source === "NVD" || source === "CVE") {
      if (id.startsWith("CVE-")) cve.push(id);
    }
  }
  for (const item of issue.attributes?.classes || []) {
    const id = String(item.id || "");
    if (id.startsWith("CWE-") || String(item.source || "").toUpperCase() === "CWE") cwe.push(id);
  }
  return { cve: unique(cve), cwe: unique(cwe) };
}

function cvss(issue) {
  const rows = issue.attributes?.severities || [];
  const preferred = rows.find((row) => String(row.source || "").toLowerCase() === "snyk") || rows[0];
  if (!preferred) return { score: "", vector: "" };
  return {
    score: preferred.score == null ? "" : String(preferred.score),
    vector: preferred.vector || ""
  };
}

function exploitMaturity(issue) {
  const levels = issue.attributes?.exploit_details?.maturity_levels
    || issue.attributes?.slots?.exploit_details?.maturity_levels
    || [];
  return unique(levels.map((level) => level.level || level.type || "")).join(", ");
}

function disclosureDate(issue) {
  const disclosed = (issue.attributes?.problems || [])
    .map((problem) => dateOnly(problem.disclosed_at))
    .filter(Boolean)
    .sort();
  if (disclosed.length) return disclosed[0];
  return dateOnly(issue.attributes?.slots?.disclosure_time) || dateOnly(issue.attributes?.created_at);
}

function issueUrl(orgSlug, projectId, issueId) {
  return `https://app.snyk.io/org/${encodeURIComponent(orgSlug)}/project/${projectId}#issue-${encodeURIComponent(issueId)}`;
}

function repositoryPath(projectName) {
  const name = String(projectName || "");
  const matched = name.match(/^(.*?)\([^)]*\)(?::.*)?$/);
  if (matched && matched[1]) return matched[1];
  const colon = name.indexOf(":");
  return (colon > 0 ? name.slice(0, colon) : name).trim();
}

function repositoryLeaf(path) {
  const parts = String(path).split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : String(path);
}

function projectMatchesRepository(projectName, filter) {
  const path = repositoryPath(projectName);
  const wanted = filter.trim().replace(/\\/g, "/").replace(/\.git$/i, "").replace(/\/+$/, "");
  const same = (left, right) => left.toLowerCase() === right.toLowerCase();
  return same(path, wanted)
    || same(repositoryLeaf(path), wanted)
    || path.toLowerCase().endsWith(`/${wanted.toLowerCase()}`);
}

function orgConfig() {
  const configPath = join(dirname(fileURLToPath(import.meta.url)), "..", "org-repositories.json");
  return JSON.parse(readFileSync(configPath, "utf8"));
}

function profileSettings(slug) {
  const data = orgConfig();
  return (data.orgs || []).find((item) => item.slug === slug) || null;
}

function profileRepositories(slug) {
  const org = profileSettings(slug);
  return org && Array.isArray(org.repositories) ? org.repositories : [];
}

function isDockerReportOnly(ecosystem) {
  return /^(dockerfile|docker|container)$/i.test(String(ecosystem || ""));
}

function highestSeverity(issues) {
  let best = issues[0] ? issues[0].severity : "low";
  for (const issue of issues) {
    if ((SEVERITY_RANK[issue.severity] ?? -1) > (SEVERITY_RANK[best] ?? -1)) best = issue.severity;
  }
  return best.charAt(0).toUpperCase() + best.slice(1);
}

const orgSlug = readRequired(
  "SNYK_ORG_SLUG",
  "Missing SNYK_ORG_SLUG. Ask for the org slug only."
);
const token = tokenForOrg(orgSlug);
const branch = readRequired(
  "SNYK_SCAN_BRANCH",
  "Missing SNYK_SCAN_BRANCH. Ask for the branch name only."
);
const repoFilter = (process.env.SNYK_REPO || "").trim();

const orgs = await paginate(`${API_BASE}/rest/orgs?version=${VERSION}&limit=100`, token);
const org = orgs.find((item) => item.attributes && item.attributes.slug === orgSlug);
if (!org) fail(1, `Snyk org slug not found: ${orgSlug}`);

const projectQuery = new URLSearchParams({
  version: VERSION,
  limit: "100",
  target_reference: branch
});
const projects = await paginate(
  `${API_BASE}/rest/orgs/${org.id}/projects?${projectQuery}`,
  token
);
const monitoredProjects = projects.filter((project) => {
  const reference = String(project.attributes?.target_reference || "");
  return reference.toLowerCase() === branch.toLowerCase();
});
const profileRepos = profileRepositories(orgSlug);
const coveredProjects = profileRepos.length
  ? monitoredProjects.filter((project) => profileRepos.some((repo) => repositoryPath(project.attributes?.name || "").toLowerCase() === repo.toLowerCase()))
  : monitoredProjects;
const reposWithProjects = unique(coveredProjects.map((project) => repositoryPath(project.attributes?.name || "")));
let repositories = profileRepos.length ? profileRepos : reposWithProjects;
let scopedProjects = coveredProjects;
if (repoFilter) {
  const chosen = repositories.filter((repo) => projectMatchesRepository(`${repo}(branch)`, repoFilter));
  if (chosen.length === 0) {
    fail(1, `No monitored repository matched ${repoFilter}. Repositories: ${repositories.join(", ")}`);
  }
  if (chosen.length > 1) {
    fail(1, `Repository name matched more than one path: ${chosen.join(", ")}`);
  }
  repositories = chosen;
  scopedProjects = coveredProjects.filter((project) => repositoryPath(project.attributes?.name || "").toLowerCase() === chosen[0].toLowerCase());
}
const repositoriesWithoutProjects = repositories.filter((repo) => !reposWithProjects.some((found) => found.toLowerCase() === repo.toLowerCase()));

process.stderr.write(`Org resolved. Branch ${branch}. Repositories: ${repositories.join(", ")}. Projects: ${scopedProjects.length}\n`);
if (repositoriesWithoutProjects.length) {
  process.stderr.write(`No monitored projects: ${repositoriesWithoutProjects.join(", ")}\n`);
}

const groups = new Map();
let findingsWithoutPackage = 0;
const projectById = new Map(scopedProjects.map((project) => [project.id, project]));

function absorbIssue(issue) {
  const projectId = issue.relationships?.scan_item?.data?.id;
  const project = projectById.get(projectId);
  if (!project) return;
  const attrs = issue.attributes || {};
  const severity = String(attrs.effective_severity_level || "").toLowerCase();
  const issueType = String(attrs.type || "unknown");
  if (attrs.ignored === true || (attrs.status && attrs.status !== "open")) return;
  if (!Object.hasOwn(SEVERITY_RANK, severity)) return;

  const projectName = project.attributes?.name || projectId;
  const ecosystem = project.attributes?.type || "unknown";
  const id = snykIssueId(issue);
  const found = { packages: [], purls: [] };
  collectPackages(attrs.coordinates || [], found, 0);
  const namedPackage = found.packages[0]?.name || "";
  if (!namedPackage) findingsWithoutPackage += 1;
  const packageName = namedPackage || id;
  const groupEcosystem = namedPackage ? ecosystem : issueType;
  const fixes = [];
  collectFixes(attrs.coordinates || [], fixes, 0);
  const paths = [];
  collectPaths(attrs.coordinates || [], paths, [], 0);
  const ids = identifiers(issue);
  const score = cvss(issue);
  const groupKey = `${groupEcosystem}/${packageName}`;
  if (!groups.has(groupKey)) {
    groups.set(groupKey, {
      ecosystem: groupEcosystem,
      packageName,
      groupKey,
      packageBacked: Boolean(namedPackage),
      issues: new Map()
    });
  }
  const bucket = groups.get(groupKey);
  const existing = bucket.issues.get(id) || {
    snykIssueId: id,
    issueType,
    cve: [],
    cwe: [],
    title: attrs.title || "",
    severity,
    cvss: score.score,
    cvssVector: score.vector,
    currentVersions: [],
    fixedVersions: [],
    exploitMaturity: exploitMaturity(issue),
    dependencyPaths: [],
    affectedProjects: [],
    disclosureDate: disclosureDate(issue),
    url: issueUrl(orgSlug, projectId, id),
    projectIds: [projectId]
  };
  existing.cve = unique([...existing.cve, ...ids.cve]);
  existing.cwe = unique([...existing.cwe, ...ids.cwe]);
  existing.currentVersions = unique([
    ...existing.currentVersions,
    ...found.packages.filter((pkg) => pkg.name === packageName).map((pkg) => pkg.version)
  ]);
  existing.fixedVersions = unique([...existing.fixedVersions, ...fixes]);
  existing.dependencyPaths = unique([...existing.dependencyPaths, ...paths]);
  existing.affectedProjects = unique([...existing.affectedProjects, projectName]);
  existing.projectIds = unique([...(existing.projectIds || []), projectId]);
  if (!existing.exploitMaturity) existing.exploitMaturity = exploitMaturity(issue);
  if (!existing.disclosureDate) existing.disclosureDate = disclosureDate(issue);
  if (!existing.cvss && score.score) {
    existing.cvss = score.score;
    existing.cvssVector = score.vector;
  }
  bucket.issues.set(id, existing);
}

async function fetchIssuesByProject() {
  const queue = scopedProjects.slice();
  const found = [];
  const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
    while (queue.length) {
      const project = queue.shift();
      if (!project) return;
      const params = new URLSearchParams({
        version: VERSION,
        limit: "100",
        "scan_item.id": project.id,
        "scan_item.type": "project",
        ignored: "false",
        status: "open"
      });
      params.set("effective_severity_level", "critical,high,medium,low");
      let page;
      try {
        page = await paginate(`${API_BASE}/rest/orgs/${org.id}/issues?${params}`, token);
      } catch (err) {
        const message = String(err && err.message || "");
        if (err && err.status === 400 && /\bstatus\b/i.test(message) && !/effective_severity_level/i.test(message)) {
          params.delete("status");
          page = await paginate(`${API_BASE}/rest/orgs/${org.id}/issues?${params}`, token);
        } else {
          throw err;
        }
      }
      found.push(...page);
    }
  });
  await Promise.all(workers);
  return found;
}

const issueQueryStarted = Date.now();
const orgParams = new URLSearchParams({
  version: VERSION,
  limit: "100",
  ignored: "false",
  status: "open"
});
orgParams.set("effective_severity_level", "critical,high,medium,low");
let rawIssues;
let issueQuery = "org";
try {
  rawIssues = await paginate(`${API_BASE}/rest/orgs/${org.id}/issues?${orgParams}`, token);
} catch (err) {
  const message = String(err && err.message || "");
  if (err && err.status === 400 && /\bstatus\b/i.test(message) && !/effective_severity_level/i.test(message)) {
    orgParams.delete("status");
    rawIssues = await paginate(`${API_BASE}/rest/orgs/${org.id}/issues?${orgParams}`, token);
  } else if (err && err.status === 400) {
    issueQuery = "per-project";
    rawIssues = await fetchIssuesByProject();
  } else {
    throw err;
  }
}
for (const issue of rawIssues) absorbIssue(issue);
const elapsedMs = Date.now() - issueQueryStarted;
process.stderr.write(`Issues query: ${issueQuery}. Elapsed ms: ${elapsedMs}\n`);

const groupList = [...groups.values()].map((group) => {
  const issues = [...group.issues.values()].sort((a, b) => {
    const bySeverity = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (bySeverity) return bySeverity;
    return a.snykIssueId.localeCompare(b.snykIssueId);
  });
  const count = (level) => issues.filter((issue) => issue.severity === level).length;
  return {
    ecosystem: group.ecosystem,
    packageName: group.packageName,
    groupKey: group.groupKey,
    highestSeverity: highestSeverity(issues),
    criticalCount: count("critical"),
    highCount: count("high"),
    mediumCount: count("medium"),
    lowCount: count("low"),
    issueCount: issues.length,
    fixedVersions: unique(issues.flatMap((issue) => issue.fixedVersions)),
    ticketRequired: !isDockerReportOnly(group.ecosystem) && count("critical") + count("high") > 0,
    issues
  };
}).sort((a, b) => {
  const bySeverity = (SEVERITY_RANK[b.highestSeverity.toLowerCase()] || 0)
    - (SEVERITY_RANK[a.highestSeverity.toLowerCase()] || 0);
  if (bySeverity) return bySeverity;
  if (b.issueCount !== a.issueCount) return b.issueCount - a.issueCount;
  return a.groupKey.localeCompare(b.groupKey);
});

async function snykV1(url, options = {}) {
  let res;
  try {
    res = await fetch(url, {
      method: options.method || "GET",
      headers: {
        Authorization: authHeader(token),
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {})
      },
      body: options.body
    });
  } catch (err) {
    throw transportError(err, token);
  }
  const text = await res.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  if (!res.ok) {
    const detail = body && (body.message || body.error || body.userMessage) || "";
    throw new ApiError(res.status, `Snyk Jira request failed (${res.status}). ${redact(detail, token)}`.trim(), 1);
  }
  return body;
}

async function linkedJiraByProject(projectId) {
  const body = await snykV1(`${API_BASE}/v1/org/${orgSlug}/project/${projectId}/jira-issues`);
  const links = new Map();
  if (!body || typeof body !== "object") return links;
  for (const [issueId, rows] of Object.entries(body)) {
    const key = Array.isArray(rows) && rows[0] && rows[0].jiraIssue && rows[0].jiraIssue.key;
    if (key) links.set(issueId, key);
  }
  return links;
}

async function createLinkedTickets(groupsToCreate) {
  const created = [];
  const skipped = [];
  const profile = profileSettings(orgSlug);
  const projectKey = (process.env.JIRA_PROJECT_KEY || (profile && profile.jiraProjectKey) || "").trim();
  const issueType = (process.env.JIRA_ISSUE_TYPE || "Vulnerability").trim();
  if (!projectKey) fail(2, "Missing JIRA_PROJECT_KEY. Ask for the Jira project key only.");
  const cache = new Map();
  const ledger = loadLedger();
  let ledgerDirty = false;
  const keepTicket = (groupKey, jiraKey, fixedVersions, baselineOnly) => {
    rememberTicket(ledger, orgSlug, groupKey, jiraKey, fixedVersions, { baselineOnly });
    ledgerDirty = true;
  };
  for (const group of groupsToCreate) {
    const linkable = group.issues.filter((issue) => issue.issueType === "package_vulnerability" || issue.issueType === "license");
    if (!linkable.length) {
      skipped.push({ groupKey: group.groupKey, jiraKey: "", reason: "Snyk links vulnerabilities and license issues only" });
      continue;
    }
    let existingKey = "";
    for (const issue of linkable) {
      for (const projectId of issue.projectIds || []) {
        if (!cache.has(projectId)) cache.set(projectId, await linkedJiraByProject(projectId));
        const known = cache.get(projectId).get(issue.snykIssueId);
        if (known) existingKey = known;
      }
    }
    if (existingKey) {
      keepTicket(group.groupKey, existingKey, group.fixedVersions, true);
      skipped.push({ groupKey: group.groupKey, jiraKey: existingKey, reason: "existing Snyk link" });
      continue;
    }
    const prior = ledger[orgSlug] && ledger[orgSlug][group.groupKey];
    const decision = decidePriorTicket(prior, group.fixedVersions);
    if (decision.action === "skip") {
      keepTicket(group.groupKey, prior.jiraKey, decision.baseline || group.fixedVersions, true);
      skipped.push({ groupKey: group.groupKey, jiraKey: prior.jiraKey, reason: decision.reason });
      continue;
    }
    const chosen = linkable[0];
    const projectId = (chosen.projectIds || [])[0];
    const rawScore = String(chosen.cvss ?? "").trim();
    const cvssScore = Number(rawScore);
    if (!rawScore || !Number.isFinite(cvssScore)) {
      skipped.push({ groupKey: group.groupKey, jiraKey: "", reason: "CVSS score missing" });
      continue;
    }
    const summary = ticketSummary(group, chosen);
    const priority = jiraPriority(group.highestSeverity);
    const config = orgConfig();
    const jiraFields = config.jiraFields || {};
    const jiraDefaults = config.jiraDefaults || {};
    const assigneeAccountId = (jiraDefaults.assigneeAccountId || process.env.JIRA_ASSIGNEE_ACCOUNT_ID || "").trim();
    const exploitable = exploitableValue(linkable);
    const product = profile.product;
    const productPortfolio = profile.productPortfolio || jiraDefaults.productPortfolio;
    if (!product || !productPortfolio) {
      fail(2, "Missing product or productPortfolio in org-repositories.json.");
    }
    try {
      const body = await snykV1(
        `${API_BASE}/v1/org/${orgSlug}/project/${projectId}/issue/${encodeURIComponent(chosen.snykIssueId)}/jira-issue`,
        {
          method: "POST",
          body: JSON.stringify({
            fields: {
              project: { key: projectKey },
              issuetype: { name: issueType },
              summary,
              priority: { id: priority.id },
              ...(assigneeAccountId ? { assignee: { accountId: assigneeAccountId } } : {}),
              ...(jiraFields.vulnerabilitySeverity
                ? { [jiraFields.vulnerabilitySeverity]: { value: severityLabel(group.highestSeverity) } }
                : {}),
              ...(jiraFields.teamOwner && jiraDefaults.teamOwner
                ? { [jiraFields.teamOwner]: { value: jiraDefaults.teamOwner } }
                : {}),
              ...(jiraFields.exposureClass && jiraDefaults.exposureClassId
                ? { [jiraFields.exposureClass]: { id: jiraDefaults.exposureClassId } }
                : {}),
              ...(jiraFields.exploitable && exploitable
                ? { [jiraFields.exploitable]: { value: exploitable } }
                : {}),
              [jiraFields.product]: { value: product },
              [jiraFields.productPortfolio]: { value: productPortfolio },
              [jiraFields.cvssScore]: cvssScore,
              [jiraFields.observedOn]: { value: jiraDefaults.observedOn },
              [jiraFields.vulnerabilitySource]: { value: jiraDefaults.vulnerabilitySource },
              [jiraFields.details]: jiraDetails(chosen),
              [jiraFields.vulnerabilityClassification]: [{ value: jiraDefaults.vulnerabilityClassification }]
            }
          })
        }
      );
      let jiraKey = body && body.jiraIssue && body.jiraIssue.key || "";
      if (!jiraKey) {
        cache.set(projectId, await linkedJiraByProject(projectId));
        jiraKey = cache.get(projectId).get(chosen.snykIssueId) || "";
      }
      created.push({ groupKey: group.groupKey, jiraKey, snykIssueId: chosen.snykIssueId, url: chosen.url });
      if (jiraKey) {
        if (!cache.has(projectId)) cache.set(projectId, new Map());
        cache.get(projectId).set(chosen.snykIssueId, jiraKey);
        keepTicket(group.groupKey, jiraKey, group.fixedVersions, false);
      }
    } catch (err) {
      skipped.push({ groupKey: group.groupKey, jiraKey: "", reason: redact(err && err.message ? err.message : err, token) });
    }
  }
  if (ledgerDirty) saveLedger(ledger);
  return { created, skipped };
}

function jiraDetails(issue) {
  const introduced = issue.currentVersions.length ? `introduced ${issue.currentVersions.join(", ")}` : "";
  const fixed = issue.fixedVersions.length ? `fixed ${issue.fixedVersions.join(", ")}` : "";
  const text = [
    issue.title,
    issue.cve.join(", ") || issue.snykIssueId,
    issue.cwe.join(", "),
    introduced,
    fixed,
    issue.url
  ].filter(Boolean).join(". ");
  return text.length <= 255 ? text : `${text.slice(0, 252)}...`;
}

function teamDisplayName(teamOwner) {
  const id = String(teamOwner || "TEAM-243")
    .trim()
    .replace(/^TEAM-/i, "");
  return `Team-${id}`;
}

function reportDateLabel(date = new Date()) {
  return new Intl.DateTimeFormat("en-GB", {
    timeZone: process.env.REPORT_TIMEZONE || "Asia/Calcutta",
    day: "numeric",
    month: "short",
    year: "numeric"
  }).format(date);
}

function resolveGroupKeyFromSummary(summary, groupList) {
  const matched = String(summary || "").match(/\[Snyk\]\s+([^—\s]+)/);
  if (!matched) return "";
  const token = matched[1].trim();
  const hit = groupList.find(
    (group) =>
      group.packageName === token
      || group.groupKey === token
      || group.groupKey.endsWith(`/${token}`)
  );
  if (hit) return hit.groupKey;
  return token.includes("/") ? token : `npm/${token}`;
}

function pickDisplayIssue(group, snykIssueId) {
  const issues = group.issues.filter(
    (issue) => issue.issueType === "package_vulnerability" || issue.issueType === "license"
  );
  const ranked = [...issues].sort(
    (a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)
  );
  if (snykIssueId) {
    const exact = ranked.find((issue) => issue.snykIssueId === snykIssueId);
    if (exact) return exact;
  }
  return ranked.find((issue) => issue.severity === "high") || ranked[0];
}

async function jiraSearch(jql) {
  const email = (process.env.JIRA_EMAIL || "").trim();
  const apiToken = (process.env.JIRA_API_TOKEN || "").trim();
  if (!email || !apiToken) return null;
  const site = (process.env.JIRA_SITE || "https://connectwisedev.atlassian.net").replace(/\/$/, "");
  try {
    const res = await fetch(`${site}/rest/api/3/search`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${Buffer.from(`${email}:${apiToken}`).toString("base64")}`,
        Accept: "application/json",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        jql,
        maxResults: 50,
        fields: ["summary", "created", "status"]
      })
    });
    if (!res.ok) return null;
    const body = await res.json();
    return Array.isArray(body.issues) ? body.issues : [];
  } catch {
    return null;
  }
}

async function buildDailyReport({
  orgSlug,
  branch,
  counts,
  groupList,
  jiraResult,
  teamOwner,
  product,
  projectKey
}) {
  const groupByKey = new Map(groupList.map((group) => [group.groupKey, group]));
  const scope = `project = ${projectKey} AND "Team Owner" = ${teamOwner} AND "Product" = "${product}"`;
  const jiraCreatedToday = await jiraSearch(`${scope} AND created >= startOfDay() ORDER BY created ASC`);
  const jiraGroom = await jiraSearch(`${scope} AND status = "Ready to Groom" ORDER BY key ASC`);

  const newTickets = new Map();
  for (const item of jiraResult.created) {
    if (!item.jiraKey) continue;
    newTickets.set(item.jiraKey, {
      jiraKey: item.jiraKey,
      groupKey: item.groupKey,
      snykIssueId: item.snykIssueId
    });
  }
  if (jiraCreatedToday) {
    for (const issue of jiraCreatedToday) {
      if (!issue.key) continue;
      newTickets.set(issue.key, {
        jiraKey: issue.key,
        groupKey: resolveGroupKeyFromSummary(issue.fields?.summary, groupList),
        snykIssueId: ""
      });
    }
  }

  const lines = [
    `Snyk daily count — ${teamDisplayName(teamOwner)}`,
    `Org: ${orgSlug}`,
    `Branch: ${branch}`,
    `Date: ${reportDateLabel()}`,
    `Critical: ${counts.critical}`,
    `High: ${counts.high}`,
    `Medium: ${counts.medium}`,
    `Low: ${counts.low}`,
    `New tickets today: ${newTickets.size}`
  ];
  for (const entry of [...newTickets.values()].sort((a, b) => a.jiraKey.localeCompare(b.jiraKey))) {
    const group = groupByKey.get(entry.groupKey);
    if (!group) {
      lines.push(`- ${entry.jiraKey} ${entry.groupKey || "unknown"}`);
      continue;
    }
    const issue = pickDisplayIssue(group, entry.snykIssueId);
    const cve = (issue.cve || [])[0] || "";
    const cvePart = cve ? ` (${cve})` : "";
    lines.push(`- ${entry.jiraKey} ${entry.groupKey} — ${issue.title}${cvePart}`);
  }
  const groom = jiraGroom || [];
  lines.push(`Ready to Groom: ${groom.length}`);
  if (!groom.length) lines.push("- none");
  for (const issue of groom) {
    const groupKey = resolveGroupKeyFromSummary(issue.fields?.summary, groupList);
    lines.push(`- ${issue.key} ${groupKey || "unknown"}`);
  }
  return lines;
}

const createJira = process.env.SNYK_CREATE_JIRA === "1";
const jiraResult = createJira
  ? await createLinkedTickets(groupList.filter((group) => group.ticketRequired))
  : { created: [], skipped: [] };

const counts = { critical: 0, high: 0, medium: 0, low: 0, packages: groupList.length, ticketPackages: 0 };
for (const group of groupList) {
  counts.critical += group.criticalCount;
  counts.high += group.highCount;
  counts.medium += group.mediumCount;
  counts.low += group.lowCount;
  if (group.ticketRequired) counts.ticketPackages += 1;
}

const report = {
  source: "snyk-rest-issues",
  orgSlug,
  branch,
  repositoryScope: repoFilter || (profileRepos.length ? "org-targets" : "all"),
  repositories,
  repositoriesWithoutProjects,
  scannedAt: new Date().toISOString(),
  elapsedMs,
  issueQuery,
  counts,
  findingsWithoutPackage,
  jiraCreated: jiraResult.created,
  jiraSkipped: jiraResult.skipped,
  groups: groupList
};
const reportPath = join(tmpdir(), `snyk-vuln-tickets-${orgSlug}.json`);
writeFileSync(reportPath, JSON.stringify(report));

const profileForReport = profileSettings(orgSlug);
const jiraDefaultsForReport = orgConfig().jiraDefaults || {};
const dailyLines = await buildDailyReport({
  orgSlug,
  branch,
  counts,
  groupList,
  jiraResult,
  teamOwner: jiraDefaultsForReport.teamOwner || "TEAM-243",
  product: profileForReport?.product || "CW End User Portal",
  projectKey: (process.env.JIRA_PROJECT_KEY || profileForReport?.jiraProjectKey || "CPL").trim()
});

function projectLabel(projectName) {
  const name = String(projectName || "");
  const matched = name.match(/^(.*?)\([^)]*\)(?::(.*))?$/);
  if (!matched) return repositoryLeaf(name);
  const leaf = repositoryLeaf(matched[1]);
  return matched[2] ? `${leaf}:${matched[2]}` : leaf;
}

function issueLine(issue) {
  const identity = [issue.cve.join(", "), issue.cwe.join(", ")].filter(Boolean).join(" / ") || "no CVE/CWE";
  const fixed = issue.fixedVersions.length ? `fixed ${issue.fixedVersions.join(", ")}` : "no fixed version";
  const projects = issue.affectedProjects.map(projectLabel).join(", ");
  return `- ${issue.severity} ${issue.issueType} ${issue.snykIssueId} — ${issue.title} (${identity}; ${fixed}; ${projects})`;
}

const lines = [
  "Snyk findings",
  `Org: ${orgSlug}`,
  `Branch: ${branch}`,
  `Scope: ${report.repositoryScope}`,
  `Repositories: ${repositories.join(", ") || "none"}`,
  `Projects: ${scopedProjects.length}`,
  `Elapsed: ${elapsedMs} ms`,
  "",
  `Critical ${counts.critical} | High ${counts.high} | Medium ${counts.medium} | Low ${counts.low} | Packages ${counts.packages} | Tickets needed ${counts.ticketPackages}`,
  "",
  "Severity count",
  `- Critical: ${counts.critical}`,
  `- High: ${counts.high}`,
  `- Medium: ${counts.medium}`,
  `- Low: ${counts.low}`,
  ""
];
if (repositoriesWithoutProjects.length) {
  lines.push(`No monitored projects: ${repositoriesWithoutProjects.join(", ")}`, "");
}
lines.push("Open one ticket");
const ticketGroups = groupList.filter((group) => group.ticketRequired);
const reportGroups = groupList.filter((group) => !group.ticketRequired && group.highestSeverity.toLowerCase() !== "low");
if (!ticketGroups.length) lines.push("- none");
for (const group of ticketGroups) {
  lines.push(`- ${group.groupKey} — ${group.highestSeverity} (${group.criticalCount}C / ${group.highCount}H / ${group.mediumCount}M)`);
  for (const issue of group.issues) lines.push(`  ${issueLine(issue)}`);
}
lines.push("", "Report only");
if (!reportGroups.length) lines.push("- none");
for (const group of reportGroups) {
  lines.push(`- ${group.groupKey} — ${group.highestSeverity} (${group.criticalCount}C / ${group.highCount}H / ${group.mediumCount}M)`);
  for (const issue of group.issues) lines.push(`  ${issueLine(issue)}`);
}
lines.push("", "Created from Snyk");
if (!createJira) lines.push("- not run");
else if (!jiraResult.created.length) lines.push("- none");
for (const item of jiraResult.created) {
  lines.push(`- ${item.jiraKey} ${item.groupKey} ${item.snykIssueId} ${item.url}`);
}
lines.push("", "Skipped");
if (!createJira) lines.push("- not run");
else if (!jiraResult.skipped.length) lines.push("- none");
for (const item of jiraResult.skipped) {
  lines.push(`- ${item.groupKey} ${[item.jiraKey, item.reason].filter(Boolean).join(" — ")}`);
}
lines.push("", `REPORT_JSON=${reportPath}`);
const verbose = process.env.SNYK_VERBOSE === "1";
if (verbose) {
  process.stdout.write(`${lines.join("\n")}\n\n---\n\n${dailyLines.join("\n")}\n`);
} else {
  process.stdout.write(`${dailyLines.join("\n")}\n`);
}
