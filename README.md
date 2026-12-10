# idlcheck

Lint a Solana Anchor IDL before you ship the program: no recorded program address, two
instructions with one name, an `authority`/`admin`/`owner` account the program never
requires to sign, and a writable vault that any instruction can mutate with no signer in
the transaction at all.

Those are the IDL-level mistakes a client cannot work around afterwards. The fourth one
is the interesting case: an unsigned authority is not a permission, it is a parameter
that anyone can pass.

## Run

Node 20+, no dependencies:

```sh
node bin/idlcheck.js check target/idl/vault.json
node bin/idlcheck.js check target/idl/vault.json --json --fail-on-high
node bin/idlcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| W001 | high | no `address`, or one shorter than a program id |
| W002 | medium | `metadata.spec` missing |
| W003 | high | two instructions share a name |
| W004 | high | an `authority`/`admin`/`owner`-named account has `isSigner: false` |
| W005 | low | an instruction takes no accounts and no arguments |
| W006 | medium | `errors` is empty while instructions exist |
| W007 | medium | a `vault`/`treasury`/`config`/`escrow` account is writable in an instruction where nothing signs |
| W008 | low | instruction has no docs |

W004 deliberately skips accounts named `new_*`, `next_*` or `pending_*`: the account
being *installed* in a rotate or handover does not have to sign, only the one being
replaced. My first version flagged `new_authority` and a test caught it — the rule was
wrong, not the test.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/idlcheck.js check examples/vault.json
idlcheck idlcheck/report/v1 program=vault instructions=2
score=100 high=0 medium=0 low=0 pass=true
no findings

$ node bin/idlcheck.js check examples/leaky.json
idlcheck idlcheck/report/v1 program=leaky instructions=3
score=63 high=2 medium=3 low=1 pass=false
MEDIUM W002 IDL declares no spec version
HIGH   W003 duplicate instruction name(s): sweep; dispatch by name is ambiguous
HIGH   W004 set_admin.admin is described as authority-like but isSigner is false
MEDIUM W006 errors is empty, so clients cannot map a failure code to a reason
MEDIUM W007 sweep.vault is writable while nothing in the instruction signs
LOW    W008 set_admin, sweep have no docs
```

## Tests

```sh
npm test
```

17 tests cover IDL validation and defaults, each rule's firing and non-firing case, the
`new_authority` exception, duplicate-name detection, the "some undocumented vs none
documented" wording, multi-rule failures, scoring and formatting.

## Limits

- Reads the IDL only. It cannot see the handler body, so it cannot tell whether an
  account marked `isSigner: true` is actually checked, or whether a PDA is re-derived.
- W004 and W007 are name heuristics: a `vault` called `data` is invisible, and an
  account called `owner_email` would be flagged if it ever needed no signature.
- No CPI, constraint, seed or `has_one` analysis — Anchor constraints are not in the
  IDL, and that is where most of the real guard lives.
- A clean report is not a security review. It means the interface description is
  internally consistent and does not advertise the obvious mistakes.

## License

MIT
