import test from "node:test";
import assert from "node:assert/strict";
import { normaliseIdl, auditIdl, countBySeverity, scoreOf, formatReport, ruleSummary } from "../src/index.js";

const ADDRESS = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

const healthy = () => ({
  address: ADDRESS,
  metadata: { name: "vault", version: "0.1.0", spec: "0.1.0" },
  instructions: [
    {
      name: "deposit",
      accounts: [
        { name: "payer", isMut: true, isSigner: true },
        { name: "vault", isMut: true, isSigner: false },
      ],
      args: [{ name: "amount", type: "u64" }],
      docs: ["Move tokens from the payer into the vault."],
    },
    {
      name: "withdraw",
      accounts: [
        { name: "authority", isMut: false, isSigner: true },
        { name: "vault", isMut: true, isSigner: false },
      ],
      args: [{ name: "amount", type: "u64" }],
      docs: ["Return tokens to the depositor."],
    },
  ],
  errors: [{ code: 6000, msg: "Insufficient funds" }],
});

const ids = (idl) => auditIdl(idl).findings.map((f) => f.rule).sort();
const hit = (idl, id) => ids(idl).includes(id);
const withIx = (instructions) => ({ ...healthy(), instructions });
const ix = (over = {}) => ({
  name: "ping",
  accounts: [{ name: "payer", isMut: false, isSigner: true }],
  args: [{ name: "n", type: "u8" }],
  docs: ["Say hello."],
  ...over,
});

test("a healthy IDL produces no findings", () => {
  const report = auditIdl(healthy());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
  assert.equal(report.program, "vault");
  assert.deepEqual(report.instructions, ["deposit", "withdraw"]);
});

test("normaliseIdl rejects input that is not an IDL", () => {
  assert.throws(() => normaliseIdl(null), /must be a JSON object/);
  assert.throws(() => normaliseIdl([]), /must be a JSON object/);
  assert.throws(() => normaliseIdl({}), /no instructions array/);
  assert.throws(() => normaliseIdl({ instructions: [{}] }), /instruction 1 has no name/);
  assert.throws(() => normaliseIdl({ instructions: [null] }), /instruction 1 is not an object/);
});

test("normaliseIdl defaults the optional arrays", () => {
  const idl = normaliseIdl({ instructions: [{ name: "a" }] });
  assert.deepEqual(idl.instructions[0].accounts, []);
  assert.deepEqual(idl.instructions[0].args, []);
  assert.deepEqual(idl.instructions[0].docs, []);
  assert.deepEqual(idl.errors, []);
  assert.equal(idl.address, null);
});

test("W001 flags a missing address and a too-short one", () => {
  assert.ok(hit({ ...healthy(), address: undefined }, "W001"));
  assert.ok(hit({ ...healthy(), address: "abc" }, "W001"));
  assert.ok(!hit(healthy(), "W001"));
});

test("W002 flags a missing metadata.spec", () => {
  assert.ok(hit({ ...healthy(), metadata: { name: "vault" } }, "W002"));
  assert.ok(hit({ ...healthy(), metadata: undefined }, "W002"));
  assert.ok(!hit(healthy(), "W002"));
});

test("W003 flags duplicate instruction names", () => {
  assert.ok(hit(withIx([ix({ name: "go" }), ix({ name: "go" })]), "W003"));
  assert.ok(!hit(withIx([ix({ name: "go" }), ix({ name: "stop" })]), "W003"));
});

test("W004 flags an authority account that is not required to sign", () => {
  const idl = withIx([
    ix({
      name: "set_fee",
      accounts: [
        { name: "admin", isMut: false, isSigner: false },
        { name: "config", isMut: true, isSigner: false },
      ],
      args: [{ name: "bps", type: "u16" }],
    }),
  ]);
  assert.ok(hit(idl, "W004"));
  const report = auditIdl(idl);
  assert.match(report.findings.find((f) => f.rule === "W004").message, /set_fee\.admin/);
});

test("W004 accepts a signed authority and ignores unprivileged names", () => {
  assert.ok(!hit(healthy(), "W004"));
  assert.ok(
    !hit(
      withIx([
        ix({
          name: "rotate",
          accounts: [
            { name: "authority", isMut: false, isSigner: true },
            { name: "new_authority", isMut: false, isSigner: false },
          ],
        }),
      ]),
      "W004"
    )
  );
});

test("W005 flags an instruction with no accounts and no args", () => {
  assert.ok(hit(withIx([ix({ name: "noop", accounts: [], args: [] })]), "W005"));
  assert.ok(!hit(withIx([ix({ name: "noop", accounts: [], args: [{ name: "a", type: "u8" }] })]), "W005"));
});

test("W006 flags an IDL with no error definitions", () => {
  assert.ok(hit({ ...healthy(), errors: [] }, "W006"));
  assert.ok(hit({ ...healthy(), errors: undefined }, "W006"));
  assert.ok(!hit(healthy(), "W006"));
});

test("W007 flags a writable vault where nothing signs", () => {
  const idl = withIx([
    ix({
      name: "sweep",
      accounts: [
        { name: "vault", isMut: true, isSigner: false },
        { name: "dest", isMut: true, isSigner: false },
      ],
      args: [{ name: "amount", type: "u64" }],
    }),
  ]);
  assert.ok(hit(idl, "W007"));
  assert.match(auditIdl(idl).findings.find((f) => f.rule === "W007").message, /sweep\.vault/);
});

test("W007 does not fire when the instruction has a signer", () => {
  assert.ok(
    !hit(
      withIx([
        ix({
          name: "sweep",
          accounts: [
            { name: "authority", isMut: false, isSigner: true },
            { name: "vault", isMut: true, isSigner: false },
          ],
        }),
      ]),
      "W007"
    )
  );
  assert.ok(!hit(healthy(), "W007"));
});

test("W008 distinguishes a few undocumented instructions from none documented", () => {
  const some = withIx([ix({ name: "a" }), ix({ name: "b", docs: [] })]);
  assert.match(auditIdl(some).findings.find((f) => f.rule === "W008").message, /^b have no docs$/);
  const none = withIx([ix({ name: "a", docs: [] }), ix({ name: "b", docs: ["  "] })]);
  assert.match(auditIdl(none).findings.find((f) => f.rule === "W008").message, /no instruction has docs/);
  assert.ok(!hit(healthy(), "W008"));
});

test("several rules can fire on one IDL and the run fails", () => {
  const bad = {
    instructions: [
      { name: "go", accounts: [{ name: "authority", isMut: false, isSigner: false }], args: [{ name: "x", type: "u8" }], docs: [] },
    ],
  };
  const report = auditIdl(bad);
  assert.deepEqual(
    report.findings.map((f) => f.rule).sort(),
    ["W001", "W002", "W004", "W006", "W008"]
  );
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "high" }, { severity: "medium" }, { severity: "low" }]), 83);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the program, the rule and the fix", () => {
  const text = formatReport(auditIdl({ ...healthy(), address: null }));
  assert.match(text, /program=vault/);
  assert.match(text, /W001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  assert.deepEqual(ruleSummary().map((r) => r.id), ["W001", "W002", "W003", "W004", "W005", "W006", "W007", "W008"]);
});
