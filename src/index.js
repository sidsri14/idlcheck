// Lint an Anchor IDL before you ship a program.
//
// An IDL is a description of an on-chain interface, and the mistakes worth catching are
// the ones a client cannot work around afterwards: a program address nobody recorded,
// two instructions with one name, an "authority" account that the program never
// requires to sign, a vault that any instruction can mutate with no signature in the
// transaction at all.
//
// It reads the IDL JSON only. It cannot see the program source, whether PDAs are
// derived correctly, or what the handler actually does with an account. The README
// says so, because a clean report here is not a security review.

const PRIVILEGED = /(^|_)(authority|admin|owner|governance|guardian|operator)($|_)/i;
const GUARDED = /(vault|treasury|config|state|escrow|reserve)/i;

const asArray = (value) => (Array.isArray(value) ? value : []);

/** Validate the rough shape and pull out the parts the rules need. */
export function normaliseIdl(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new TypeError("IDL must be a JSON object");
  if (!Array.isArray(raw.instructions)) throw new TypeError("IDL has no instructions array");

  return {
    address: typeof raw.address === "string" ? raw.address.trim() : null,
    metadata: raw.metadata && typeof raw.metadata === "object" ? raw.metadata : null,
    instructions: raw.instructions.map((ix, i) => {
      if (!ix || typeof ix !== "object" || Array.isArray(ix)) throw new TypeError(`instruction ${i + 1} is not an object`);
      const name = typeof ix.name === "string" && ix.name.trim() !== "" ? ix.name.trim() : null;
      if (!name) throw new TypeError(`instruction ${i + 1} has no name`);
      return {
        name,
        accounts: asArray(ix.accounts).map((a) => ({
          name: typeof a?.name === "string" ? a.name : "",
          isMut: a?.isMut === true,
          isSigner: a?.isSigner === true,
        })),
        args: asArray(ix.args),
        docs: asArray(ix.docs),
      };
    }),
    errors: asArray(raw.errors),
  };
}

const WEIGHT = { high: 10, medium: 5, low: 2 };

export const RULES = [
  {
    id: "W001",
    severity: "high",
    title: "IDL records no program address",
    test(idl) {
      if (idl.address && idl.address.length >= 32) return null;
      if (!idl.address) return "no address field, so a client cannot tell which deployed program this IDL describes";
      return `address "${idl.address}" is too short to be a Solana program id`;
    },
    fix: "Commit the IDL with the address of the program it actually describes, and keep a copy per deployment.",
  },
  {
    id: "W002",
    severity: "medium",
    title: "IDL declares no spec version",
    test(idl) {
      const spec = idl.metadata?.spec;
      if (typeof spec === "string" && spec.trim() !== "") return null;
      return "metadata.spec is missing, so codegen and clients cannot tell which IDL format this is";
    },
    fix: "Emit the IDL from the toolchain that produced the program so metadata.spec is set.",
  },
  {
    id: "W003",
    severity: "high",
    title: "Two instructions share a name",
    test(idl) {
      const seen = new Map();
      for (const ix of idl.instructions) seen.set(ix.name, (seen.get(ix.name) ?? 0) + 1);
      const dupes = [...seen.entries()].filter(([, n]) => n > 1).map(([n]) => n);
      if (dupes.length === 0) return null;
      return `duplicate instruction name(s): ${dupes.join(", ")}; dispatch by name is ambiguous`;
    },
    fix: "Rename one of them; a client calling the duplicated name has no way to state which one it meant.",
  },
  {
    id: "W004",
    severity: "high",
    title: "A privileged account is not required to sign",
    test(idl) {
      const offenders = [];
      for (const ix of idl.instructions) {
        for (const account of ix.accounts) {
          // An account being *installed* need not sign - only the one being replaced.
          // Without this exception the rule flags every rotate/transfer-authority intent.
          if (/^(new|next|pending)_/i.test(account.name)) continue;
          if (PRIVILEGED.test(account.name) && !account.isSigner) {
            offenders.push(`${ix.name}.${account.name}`);
          }
        }
      }
      if (offenders.length === 0) return null;
      const shown = `${offenders.slice(0, 4).join(", ")}${offenders.length > 4 ? ` (+${offenders.length - 4} more)` : ""}`;
      return `${shown} ${offenders.length === 1 ? "is" : "are"} described as authority-like but isSigner is false`;
    },
    fix: "Mark the account isSigner: true and check the signer in the handler; an unsigned authority is a parameter, not a permission.",
  },
  {
    id: "W005",
    severity: "low",
    title: "Instruction takes no accounts and no arguments",
    test(idl) {
      const empty = idl.instructions.filter((ix) => ix.accounts.length === 0 && ix.args.length === 0);
      if (empty.length === 0) return null;
      return `${empty.map((ix) => ix.name).join(", ")} take nothing, which is usually a placeholder that shipped`;
    },
    fix: "Remove it, or give it the accounts it needs; an instruction with no inputs cannot be constrained by anything.",
  },
  {
    id: "W006",
    severity: "medium",
    title: "No error definitions",
    test(idl) {
      if (idl.errors.length > 0) return null;
      if (idl.instructions.length === 0) return null;
      return "errors is empty, so clients cannot map a failure code to a reason";
    },
    fix: "Define error codes in the program so the IDL carries them; otherwise every failure reads as a generic 0x1770.",
  },
  {
    id: "W007",
    severity: "medium",
    title: "A vault-like account can be mutated with no signer in the instruction",
    test(idl) {
      const offenders = [];
      for (const ix of idl.instructions) {
        if (ix.accounts.some((a) => a.isSigner)) continue;
        for (const account of ix.accounts) {
          if (account.isMut && GUARDED.test(account.name)) offenders.push(`${ix.name}.${account.name}`);
        }
      }
      if (offenders.length === 0) return null;
      const unique = [...new Set(offenders)];
      return `${unique.join(", ")} ${unique.length === 1 ? "is" : "are"} writable while nothing in the instruction signs`;
    },
    fix: "Require a signer, or derive the account as a PDA and re-derive it in the handler; an unsigned writable vault is the classic drain.",
  },
  {
    id: "W008",
    severity: "low",
    title: "Instruction has no docs",
    test(idl) {
      const undocumented = idl.instructions.filter((ix) => ix.docs.length === 0 || ix.docs.every((d) => String(d).trim() === ""));
      if (undocumented.length === 0) return null;
      if (undocumented.length === idl.instructions.length) return "no instruction has docs, so the IDL is a list of names";
      return `${undocumented.map((ix) => ix.name).join(", ")} have no docs`;
    },
    fix: "Write the doc comment above the handler; it costs a line and it is the only place the intent survives.",
  },
];

export function auditIdl(raw) {
  const idl = normaliseIdl(raw);
  const findings = [];

  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(idl);
    } catch {
      message = null;
    }
    if (message) {
      findings.push({
        rule: rule.id,
        severity: rule.severity,
        title: rule.title,
        message,
        fix: rule.fix,
      });
    }
  }

  return {
    schema: "idlcheck/report/v1",
    program: idl.metadata?.name ?? null,
    instructions: idl.instructions.map((ix) => ix.name),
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
    `idlcheck ${report.schema} program=${report.program ?? "(unnamed)"} instructions=${report.instructions.length}`,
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
