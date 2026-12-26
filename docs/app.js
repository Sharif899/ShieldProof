"use strict";

const SAMPLE = [
  { timestamp: "2026-12-20T09:00:00Z", actor: "amina.demo", action: "login", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T09:30:00Z", actor: "amina.demo", action: "export", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "weekly summary", bytes_out: 2097152 },
  { timestamp: "2026-12-20T12:20:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:21:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:22:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:23:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:24:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:25:00Z", actor: "bola.demo", action: "login", outcome: "failure", source_ip: "198.51.100.23", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T12:32:00Z", actor: "bola.demo", action: "login", outcome: "success", source_ip: "198.51.100.99", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T14:00:00Z", actor: "chidi.demo", action: "login", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T14:30:00Z", actor: "chidi.demo", action: "login", outcome: "success", source_ip: "192.0.2.44", country: "GB", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T16:00:00Z", actor: "amina.demo", action: "export", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "customer archive", bytes_out: 251658240 },
  { timestamp: "2026-09-21T09:10:00Z", actor: "eze.demo", action: "login", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "", bytes_out: 0 },
  { timestamp: "2026-12-20T17:20:00Z", actor: "eze.demo", action: "export", outcome: "success", source_ip: "203.0.113.10", country: "NG", resource: "payroll archive", bytes_out: 83886080 }
];

let lastReport = null;

function el(id) {
  return document.getElementById(id);
}

function textNode(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function parseCsv(text) {
  const lines = text.trim().split(/\r?\n/).filter(Boolean);
  if (lines.length < 2) return [];
  const headers = splitCsvLine(lines[0]).map((item) => item.trim().toLowerCase());
  return lines.slice(1).map((line) => {
    const values = splitCsvLine(line);
    const record = {};
    headers.forEach((header, index) => {
      record[header] = values[index] || "";
    });
    return record;
  });
}

function splitCsvLine(line) {
  const values = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const ch = line[index];
    if (ch === '"') {
      if (quoted && line[index + 1] === '"') {
        current += '"';
        index += 1;
      } else {
        quoted = !quoted;
      }
    } else if (ch === "," && !quoted) {
      values.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  values.push(current);
  return values;
}

function normalise(record) {
  const stamp = Date.parse(record.timestamp || record.time || record.ts || "");
  if (Number.isNaN(stamp)) return null;
  const action = String(record.action || record.event || "unknown").toLowerCase().replace(/[\s-]+/g, "_");
  let outcome = String(record.outcome || record.result || record.status || "unknown").toLowerCase();
  if (outcome.includes("fail") || outcome.includes("denied")) outcome = "failure";
  if (outcome.includes("success") || outcome === "ok") outcome = "success";
  return {
    timestamp: stamp,
    actor: String(record.actor || record.user || record.username || "unknown"),
    action: action === "signin" || action === "sign_in" ? "login" : action,
    outcome,
    sourceIp: String(record.source_ip || record.ip || ""),
    country: String(record.country || "").toUpperCase().slice(0, 2),
    resource: String(record.resource || record.target || ""),
    bytesOut: Number(record.bytes_out || record.bytes_sent || 0) || 0,
    privilegeLevel: Number(record.privilege_level || 0) || 0
  };
}

function parseInput(text) {
  const trimmed = text.trim();
  if (!trimmed) return { events: [], warnings: ["input was empty"] };
  let records = [];
  const warnings = [];
  if (trimmed.startsWith("[")) {
    records = JSON.parse(trimmed);
  } else if (trimmed.startsWith("{")) {
    trimmed.split(/\r?\n/).filter(Boolean).forEach((line, index) => {
      try {
        records.push(JSON.parse(line));
      } catch (error) {
        warnings.push("line " + (index + 1) + " was not valid JSON");
      }
    });
  } else {
    records = parseCsv(trimmed);
  }
  const events = records.map(normalise).filter(Boolean);
  if (events.length !== records.length) {
    warnings.push((records.length - events.length) + " records had no usable timestamp");
  }
  events.sort((a, b) => a.timestamp - b.timestamp);
  return { events, warnings };
}

function groupBy(items, keyFn) {
  const grouped = new Map();
  items.forEach((item) => {
    const key = keyFn(item);
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(item);
  });
  return grouped;
}

function humanBytes(value) {
  if (value >= 1073741824) return (value / 1073741824).toFixed(1) + " GiB";
  if (value >= 1048576) return (value / 1048576).toFixed(1) + " MiB";
  if (value >= 1024) return (value / 1024).toFixed(1) + " KiB";
  return value + " bytes";
}

function analyse(events) {
  const bruteThreshold = Math.max(2, Number(el("bruteThreshold").value) || 5);
  const exportBytes = Math.max(1, Number(el("exportThreshold").value) || 50) * 1048576;
  const dormantMs = Math.max(1, Number(el("dormantDays").value) || 45) * 86400000;
  const findings = [];
  const byActor = groupBy(events, (event) => event.actor);

  byActor.forEach((actorEvents, actor) => {
    const failures = actorEvents.filter((event) => event.action === "login" && event.outcome === "failure");
    let start = 0;
    failures.forEach((event, index) => {
      while (event.timestamp - failures[start].timestamp > 600000) start += 1;
      const count = index - start + 1;
      const next = failures[index + 1];
      if (count >= bruteThreshold && (!next || next.timestamp - failures[start].timestamp > 600000)) {
        findings.push({
          rule: "brute_force",
          title: "Repeated login failures",
          severity: count >= bruteThreshold * 2 ? "critical" : "high",
          actor,
          summary: actor + " had " + count + " failed logins within 10 minutes.",
          action: "Confirm with the account owner, then enforce lockout and strong factors."
        });
      }
    });

    const successes = actorEvents.filter((event) => event.action === "login" && event.outcome === "success");
    successes.forEach((success) => {
      const prior = failures.filter((failure) => success.timestamp - failure.timestamp > 0 && success.timestamp - failure.timestamp <= 1800000);
      if (prior.length >= Math.max(3, bruteThreshold - 1)) {
        findings.push({
          rule: "failure_then_success",
          title: "Login success after a failure burst",
          severity: "critical",
          actor,
          summary: actor + " succeeded after " + prior.length + " failures within 30 minutes.",
          action: "Treat the session as suspect until the owner confirms it."
        });
      }
    });

    const located = successes.filter((event) => event.country);
    for (let index = 1; index < located.length; index += 1) {
      const previous = located[index - 1];
      const current = located[index];
      const gapMinutes = Math.round((current.timestamp - previous.timestamp) / 60000);
      if (previous.country !== current.country && gapMinutes >= 0 && gapMinutes < 240) {
        findings.push({
          rule: "impossible_travel",
          title: "Successful logins in two countries too close together",
          severity: gapMinutes < 60 ? "high" : "medium",
          actor,
          summary: actor + " logged in from " + previous.country + " and then " + current.country + " only " + gapMinutes + " minutes later.",
          action: "Ask the owner to confirm travel and review active sessions."
        });
      }
    }

    actorEvents.forEach((event, index) => {
      if (event.action === "export" || event.action === "download") {
        if (event.bytesOut >= exportBytes) {
          findings.push({
            rule: "data_exfiltration_volume",
            title: "Large data export volume",
            severity: event.bytesOut >= exportBytes * 4 ? "critical" : "high",
            actor,
            summary: actor + " exported " + humanBytes(event.bytesOut) + " from " + (event.resource || "an unnamed resource") + ".",
            action: "Confirm the business reason and the destination."
          });
        }
      }
      if (["role_grant", "admin_grant", "privilege_escalation", "sudo"].includes(event.action)) {
        findings.push({
          rule: "privilege_escalation",
          title: "Privilege change recorded",
          severity: event.privilegeLevel >= 3 ? "high" : "medium",
          actor,
          summary: actor + " recorded " + event.action + " on " + (event.resource || "an unnamed resource") + ".",
          action: "Match the grant to an approved change record."
        });
      }
      if (index > 0) {
        const previous = actorEvents[index - 1];
        const gapDays = Math.floor((event.timestamp - previous.timestamp) / 86400000);
        if (event.timestamp - previous.timestamp >= dormantMs) {
          findings.push({
            rule: "dormant_account",
            title: "Dormant account became active",
            severity: event.action === "export" ? "high" : "medium",
            actor,
            summary: actor + " was silent for " + gapDays + " days and then recorded " + event.action + ".",
            action: "Confirm the owner still needs the account."
          });
        }
      }
    });
  });

  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.actor.localeCompare(b.actor));
  const weights = { critical: 70, high: 40, medium: 20, low: 8 };
  const risk = findings.length ? Math.min(100, Math.max(...findings.map((item) => weights[item.severity])) + Math.min(30, (findings.length - 1) * 5)) : 0;
  return { findings, risk };
}

function renderReport(events, warnings, result) {
  const cards = el("summaryCards");
  cards.replaceChildren();
  [
    [String(events.length), "events analysed"],
    [String(result.findings.length), "findings"],
    [String(new Set(result.findings.map((item) => item.actor)).size), "actors with findings"],
    [String(result.risk), "risk of 100"]
  ].forEach(([value, label]) => {
    const card = document.createElement("div");
    card.className = "card";
    card.append(textNode("strong", value), textNode("span", label));
    cards.append(card);
  });

  const container = el("findings");
  container.replaceChildren();
  if (warnings.length) {
    container.append(textNode("p", "Warnings: " + warnings.join("; ")));
  }
  if (!result.findings.length) {
    container.append(textNode("p", "No findings. The rules found nothing to report in this input."));
  }
  result.findings.forEach((finding) => {
    const article = document.createElement("article");
    article.className = "finding " + finding.severity;
    const heading = document.createElement("h3");
    const badge = textNode("span", finding.severity, "badge " + finding.severity);
    heading.append(badge, document.createTextNode(finding.title));
    article.append(
      heading,
      textNode("p", finding.summary),
      textNode("p", "Rule " + finding.rule + ". Action: " + finding.action)
    );
    container.append(article);
  });
}

function runAnalysis() {
  try {
    const parsed = parseInput(el("logInput").value);
    const result = analyse(parsed.events);
    lastReport = {
      generatedAt: new Date().toISOString(),
      syntheticSampleAvailable: true,
      eventCount: parsed.events.length,
      findingCount: result.findings.length,
      risk: result.risk,
      warnings: parsed.warnings,
      findings: result.findings,
      methodNote: "Impossible travel uses a country change with a time gap and is a triage signal, not geographic proof."
    };
    renderReport(parsed.events, parsed.warnings, result);
    el("status").textContent = "Analysis complete. " + parsed.events.length + " events, " + result.findings.length + " findings, risk " + result.risk + " of 100.";
  } catch (error) {
    el("status").textContent = "Could not analyse that input. Check the JSON or CSV shape and try again.";
  }
}

function download(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function csvCell(value) {
  const text = String(value == null ? "" : value);
  return '"' + text.replace(/"/g, '""') + '"';
}

async function hashFile(file) {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function inspectMedia() {
  const files = Array.from(el("mediaFiles").files || []);
  const container = el("mediaResults");
  container.replaceChildren();
  if (!files.length) return;
  const list = document.createElement("ul");
  list.className = "resultList";
  const seen = new Map();
  for (const file of files.slice(0, 100)) {
    const digest = await hashFile(file);
    const duplicate = seen.has(digest);
    seen.set(digest, file.name);
    const item = document.createElement("li");
    item.append(
      textNode("strong", file.name),
      document.createTextNode(" " + (file.type || "unknown type") + ", " + humanBytes(file.size) + (duplicate ? ", exact duplicate in this batch" : "") + " "),
      textNode("code", digest)
    );
    list.append(item);
  }
  container.append(
    textNode("p", files.length + " files hashed locally. Exact duplicates share one SHA 256 value."),
    list
  );
}

function defang(value) {
  return value
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/@/g, "[at]")
    .replace(/\./g, "[.]")
    .replace("://", "[://]");
}

function scanIndicators() {
  const text = el("indicatorInput").value;
  const container = el("indicatorResults");
  container.replaceChildren();
  const patterns = [
    ["url", /\bhttps?:\/\/[^\s<>"')\]]+/gi],
    ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
    ["ipv4", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g],
    ["sha256", /\b[a-fA-F0-9]{64}\b/g],
    ["cve", /\bCVE-\d{4}-\d{4,7}\b/gi]
  ];
  const list = document.createElement("ul");
  list.className = "resultList";
  let total = 0;
  patterns.forEach(([kind, pattern]) => {
    const values = Array.from(new Set(text.match(pattern) || []));
    values.slice(0, 50).forEach((value) => {
      total += 1;
      const item = document.createElement("li");
      item.append(textNode("strong", kind + " "), textNode("code", defang(value)));
      list.append(item);
    });
  });
  const secretPatterns = [
    ["private key block", /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/],
    ["github token shape", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/],
    ["aws access key shape", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
    ["assigned secret shape", /\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*[^\s"']{8,}/i]
  ];
  secretPatterns.forEach(([kind, pattern]) => {
    if (pattern.test(text)) {
      total += 1;
      list.append(textNode("li", "Secret warning: " + kind + " found. Value redacted. Rotate it if it is real."));
    }
  });
  container.append(
    textNode("p", total ? total + " items found. Indicators are defanged and secret values are redacted." : "No indicators or secret shapes found."),
    list
  );
}

el("loadSample").addEventListener("click", () => {
  el("logInput").value = SAMPLE.map((record) => JSON.stringify(record)).join("\n");
  el("status").textContent = "Synthetic sample loaded. Accounts and addresses are fictional.";
  runAnalysis();
});
el("runAnalysis").addEventListener("click", runAnalysis);
el("downloadJson").addEventListener("click", () => {
  if (!lastReport) runAnalysis();
  download("shieldproof report.json", JSON.stringify(lastReport, null, 2), "application/json");
});
el("downloadCsv").addEventListener("click", () => {
  if (!lastReport) runAnalysis();
  const rows = [["rule", "title", "severity", "actor", "summary", "action"]];
  lastReport.findings.forEach((finding) => {
    rows.push([finding.rule, finding.title, finding.severity, finding.actor, finding.summary, finding.action]);
  });
  download("shieldproof findings.csv", rows.map((row) => row.map(csvCell).join(",")).join("\n"), "text/csv");
});
el("mediaFiles").addEventListener("change", inspectMedia);
el("scanIndicators").addEventListener("click", scanIndicators);

el("logInput").value = SAMPLE.map((record) => JSON.stringify(record)).join("\n");
runAnalysis();
