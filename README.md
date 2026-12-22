# The Carboni Green open verifier

This module checks a Carboni Green **certificate**, **cancellation statement** or **CBAM evidence bundle** without
Carboni. It reads three inputs and nothing else:

1. the file the holder handed over;
2. a public Hedera mirror node;
3. the deployment's **trust root**, a small JSON document that names the registry's topics.

It reads no Carboni route, database, archive or credential, and it sends nothing to the registry. The registry's own
checks import this module's packages, so the rule a third party checks is the rule the registry enforced.

The rules are stated in [GUIDE.md](GUIDE.md). The guide quotes them from the Carboni Green specification, unchanged,
under the specification's own section numbers: the guide's section 10.1 is the specification's `A2 §10.1`. Where the two
differ the specification governs.

## What it checks

- **A certificate**: its record hash, its `ISSUED` message, the operator-signed meter data it rests on, the issuer's
  key at the instant it signed, EgyptERA's release of its period, and every later act on it (transfer, retirement,
  revocation, expiry). A2 §10.1 lists each step (`W1` to `W17`).
- **A statement**: its hash, the issuer's signature, its anchored echo, and for every certificate it cites the
  certificate walk above and who held the range when it was retired (A2 §10.1 steps `S1` to `S11`, and A2 §10.2).
- **An evidence bundle**: its member set, its signature, and each node against the anchored message it names (A2 §10.1
  and A2 §11.4).

Every run ends with the limits of what it proves: the claims no ledger message can establish, numbered `L1` onward in
A2 §10.1. A meter reading being true is the first of them.

## Inputs

**The holder's file.** One of:

- a certificate's verification file, as JSON;
- a statement, as its JSON or as the registry's statement PDF, which carries the signed JSON and the statement's
  verification record as attachments;
- an evidence bundle, as JSON.

A statement given as bare JSON has no verification record. Pass one with `--record`, or the steps that read it end
`INCOMPLETE`.

**The mirror.** Any Hedera mirror node's REST API. The trust root names the mirrors to read; `--mirror` reads others.

**The trust root.** One JSON document per deployment. A2 §10.1 gives its members, its hash and the roots this
verifier refuses. It is the one input taken on trust: it fixes which topics are the registry's. Obtain it from a source
other than the file you are checking. Every run prints its SHA-256 first.

**A witness file (optional).** Each topic is read whole from its first message and its running hashes are recomputed.
The end of each stretch is then compared with a second source. Where the trust root names a second mirror, that mirror
is the witness. Otherwise you can supply your own: query each topic with a `TopicInfoQuery` against a consensus node,
paid by your own account, and write the answers as

```json
{ "0.0.1234": { "sequence_number": 4821, "running_hash": "<base64 of the 48-byte running hash>" } }
```

with one member per topic id, both members required and no other. Any Hedera SDK can make the query. With no second
mirror and no witness file, a run on one of Hedera's own public mirrors still passes and says that no second source
witnessed it; on any other mirror it ends `PASS_ON_RECORD`.

## Formats this version reads

Each format the registry writes carries its own version number, `sv`. This verifier reads exactly the versions below.
A file or a message at any other `sv` is refused by name, never judged by the shape another version has.

| Format | `sv` | Constant |
|---|---|---|
| A certificate's verification file | 2 | `open.VerificationFileSV` |
| A statement's verification record | 2 | `open.RecordSV` |
| An evidence bundle | 3 | `bundlefmt.SV` |
| The trust root | 1 | `trustroot.SV` |
| A certificate's pre-image (its record hash's input) | 2 | `open.preImageSV` |
| Topic A, the operator-signed meter head | 3 | `head.SV` |
| Topic B, a certificate's events | 3 | `open.TopicBSV` |
| Topic C, a statement's anchor | 2 | `open.TopicCSV` |
| Topic D, the registry's acts | 4 | `open.TopicDSV` |
| Topic DID, the issuer's identity | 2 | `open.TopicDIDSV` |
| Topic R, EgyptERA's release of a period | 2 | `open.ApprovalSV` |

`open/readme_formats_test.go` holds this table to the constants in the source, in both directions.

### Tested against

This version was tested against Carboni Green's `main` branch at commit `715a8ce6`. Carboni Green has made no release
yet, so no release number is given here.

## Running it

```
go run ./cmd/carboni-verify --trust-root trust-root.json bundle STMT-….evidence-bundle.json
```

```
carboni-verify --trust-root <file> [--mirror <url>]... [--witness <file>] [--record <file>] [--json]
               [--timeout <duration>] [statement|bundle|certificate] <file>
```

- `--trust-root` is required.
- The input's kind may be named before the file; otherwise the verifier reads it from the file.
- `--mirror` (repeatable) reads other public mirrors instead of the root's. The first is read in pages, the second
  witnesses each stretch's end, and a message fetched alone must agree on every mirror.
- `--record` takes a statement's verification record beside the statement.
- `--json` prints the run as JSON, with the same exit status.
- `--timeout` bounds the whole run (10 minutes by default).

Every run prints its build, its own instant and the trust root's SHA-256 first. For an evidence bundle it prints the
bundle's summary after the verdicts. It prints the limits of what it proves last.

### Exit status

| Status | Meaning |
|---|---|
| `0` | every line is a plain `PASS` |
| `1` | any `FAIL`, `INCOMPLETE` or refusal; also a usage error, `-h`, an unreadable file, or a run that printed no verdict |
| `2` | nothing fails, and a line is `UNVERIFIABLE` or `UNDETERMINED`: a state that can clear |
| `3` | the worst line is `PASS_ON_RECORD` |

### The demonstration build

`go build -tags demo ./cmd/carboni-verify` builds a demonstration binary. It alone accepts a trust root whose network
is `mock`, read from a loopback mirror. A build without the tag refuses such a root by name (`TRUST_ROOT_MOCK`). Never
ship a `demo` build.

## The browser build

`wasm/build.sh [--trust-root <file>] [--out <file>]` writes `dist/carboni-verify.html`. It is one self-contained page
with the WebAssembly binary inlined, and it runs from a local file. With `--trust-root` the root is pinned in the page
and the page may connect only to that root's mirrors. Without it the page asks for the root file and may connect only
to Hedera's public mirrors.

The page takes the witness file as an optional upload. The browser's Print turns a run into the reader's own report.

### Reproducing a build and matching its hash

The build is reproducible: `-trimpath`, no build id, and the commit stamped in. Two builds of one commit with one trust
root and one Go toolchain give one file. To check a published page:

1. check out the commit the page names as its build;
2. install the Go version `go.mod` names;
3. run `wasm/build.sh` with the same trust root, or with none if the page pins none;
4. compare the SHA-256 the script prints with the published one, and with `shasum -a 256` of the page you were given.

A page built from a tree with uncommitted changes is stamped `-dirty` and will not match.

## Packages

| Package | What it is |
|---|---|
| `canonical` | RFC 8785 JCS, the bytes every hash and signature is over |
| `multibase` | the one public-key rendering |
| `merkle` | the Merkle construction and its inclusion proofs |
| `head` | the operator-signed head of a meter batch, its hourly leaves and their salts |
| `didres` | the issuer key at a given instant (`versionTime` resolution) |
| `stmt` | the statement hash, the issuer-signature check and the anchored echo |
| `bundlefmt` | the evidence bundle's format and the rules hash |
| `summary` | the bundle's summary, its human view |
| `safetext` | the one sanitiser for text a file supplies: controls and bidi characters printed as visible escapes |
| `trustroot` | the trust root document, its hash and its refusals |
| `mirror` | the mirror REST reads, the running-hash recomputation and the end witness |
| `pdfattach` | reads the signed bytes a registry statement PDF carries |
| `nonce` | the deterministic envelope nonce, recomputed from a row's key |
| `whsum` | overflow-safe energy sums: no total a verdict compares can wrap |
| `hourkeycheck`, `skipcheck` | source checks used by tests only; they never reach a verifier binary |
| `open` | the walks, and `Run`, which the CLI and the page share |

The module depends on nothing of the registry's. `imports_test.go` holds that.

## How this source cites its rules

Comments, tests, verdict lines and the `--help` text cite the Carboni Green specification by identifier: `A2 §10.1`,
`A4 §4.1a`, `BR-HCS-06`, `ADR-009`, `E310`, `#64`. An identifier names one place in the specification, so a search for
it finds every line of code that implements the rule, and the rule a line implements can be found from the line.

The specification is kept in the registry's repository, which is not published. Two files here stand in for it:

- [GUIDE.md](GUIDE.md) quotes the sections a verifier needs in full: `A2 §10.1`, `A2 §10.2`, `A2 §11.4` and the
  constructions they rest on.
- [SPEC-REFERENCES.md](SPEC-REFERENCES.md) lists every identifier this module cites, with one line saying what it
  names. It is generated from the module's files and the specification, and a check in the registry's repository fails
  when an identifier cited here does not resolve there or the list is out of date. `specrefs_test.go` holds the list
  to the Go source from this side.

## Tests

```
go vet ./...
go test ./...
GOOS=js GOARCH=wasm go build ./...
```

The tests make no network call. The published vectors are read from GUIDE.md, so the code and the quoted rule cannot
drift apart. `testdata/claims_census.json` maps every claim a certificate or a statement makes to the step that checks
it or the limit that states it cannot be checked, and a test holds each step to a walk that fails when the claim is
false.

## Security

Report a vulnerability privately through this repository's **Security** tab (*Report a vulnerability*). Do not open a
public issue for one.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
