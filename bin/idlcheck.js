#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { auditIdl, formatReport, ruleSummary } from "../src/index.js";

function usage() {
  console.log(`idlcheck - lint an Anchor IDL before shipping a program

usage:
  idlcheck check <idl.json> [--json] [--fail-on-high]
  idlcheck rules

Reading the IDL:
  target/idl/<program>.json from an Anchor build is what this expects.
`);
}

const stripBom = (t) => (typeof t === "string" && t.charCodeAt(0) === 0xfeff ? t.slice(1) : t);

const [, , command, ...rest] = process.argv;

if (command === "rules") {
  for (const r of ruleSummary()) console.log(`${r.id} ${r.severity.padEnd(6)} ${r.title}`);
  process.exit(0);
}

if (command !== "check" || rest.length === 0) {
  usage();
  process.exit(2);
}

const flags = new Set();
const positional = [];
for (const a of rest) {
  if (a.startsWith("--")) flags.add(a);
  else positional.push(a);
}

const target = positional[0];
if (!target) {
  usage();
  process.exit(2);
}

let raw;
try {
  raw = JSON.parse(stripBom(readFileSync(target, "utf8")));
} catch (err) {
  console.error(`idlcheck: cannot read ${target}: ${err.message}`);
  process.exit(2);
}

let report;
try {
  report = { ...auditIdl(raw), file: target };
} catch (err) {
  console.error(`idlcheck: ${err.message}`);
  process.exit(2);
}

if (flags.has("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(formatReport(report));
}

process.exit(flags.has("--fail-on-high") && !report.pass ? 1 : 0);
