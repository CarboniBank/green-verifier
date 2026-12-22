# Specification references

> Generated from this module's files and the Carboni Green specification — do not edit by hand. A change to what
> the module cites is followed by a regeneration in the registry's repository.

The comments, tests and documents of the open verifier (`github.com/CarboniBank/green-verifier`) cite the Carboni Green
specification by identifier: `A4 §5.5`, `BR-GC-04`, `E349`, `ADR-009`, `#67`. An identifier names one place in the
specification, so the rule a line of code implements can be found from the code, and the code from the rule. The
specification is kept in the registry's own repository, which is not published. This file lists every identifier
this module cites, with one line saying what it names. Where a line here and the specification differ, the
specification governs.

## How to read an identifier

| Form | What it names |
|---|---|
| `A1` … `A6`, `00`, with `§n` | A section of one of the specification's documents, listed below under the document. A bare `§n` belongs to the document named before it. |
| ``A1 `name` `` | A table, column, constraint, trigger or function of the data model. |
| `BR-…` | A numbered rule of the requirements. Each is a rule the registry enforces. |
| `US-…` | A user story of the requirements: who does what, and what the registry answers. |
| `ADR-…` | A decision between alternatives, with the alternatives it rejected and why. |
| `E…` | A dated entry of the decision log: what was decided, in the order it was decided. |
| `#N` | A question whose answer belongs to someone outside engineering (the regulator, counsel, the company). Where code cites one, its behaviour is the documented default until the answer arrives. |

## A1 — Data model: the schema, its constraints and the register of who writes each value

| Identifier | What it names |
|---|---|
| `A1 §1` | Scheme abstraction |
| `A1 §5` | GC batches + serials |
| `` A1 `cancellations` `` | Table `cancellations`: GC retirement |
| `` A1 `chk_acct_key_custody` `` | A check constraint on table `account_key_registrations` |
| `` A1 `chk_stmt_framework_shape` `` | A check constraint on table `cancellation_statements` |
| `` A1 `excl_cvr_overlap` `` | An exclusion constraint on table `claim_verifier_roster` |
| `` A1 `expires_at` `` | Column `expires_at`, as the schema's tables carry it |
| `` A1 `gc_batches` `` | Table `gc_batches` |
| `` A1 `gc_id` `` | Column `gc_id` of table `gc_batches` |
| `` A1 `meter_corrections` `` | Table `meter_corrections`: ex-post meter correction, bidirectional; Scheme Std §1.13 + Annex 4 |
| `` A1 `meter_readings.reading_id` `` | Column `reading_id` of table `meter_readings` |
| `` A1 `rules_hash` `` | Column `rules_hash` of table `gc_batches` |
| `` A1 `storage_charge_drawn_wh` `` | A function the schema defines |
| `` A1 `storage_draw_held_wh` `` | A function the schema defines |
| `` A1 `uq_acct_key_public_key` `` | An index on table `account_key_registrations` |
| `` A1 `uq_gc_storage_tag` `` | An index on table `gc_batches` |

## A2 — Hedera integration: the topics, the anchored messages, their hashes and the verification walks

| Identifier | What it names |
|---|---|
| `A2 §1` | HCS Topics — 5 at launch, +1 (Topic R) at ERA onboarding |
| `A2 §2` | Message envelope (every message, every topic) |
| `A2 §3.1` | Topic A — Meter data (the operator-signed head, both directions) |
| `A2 §3.2` | Topic B — GC lifecycle |
| `A2 §3.2.1` | Storage provenance on Topic B — `SCR_COLOURED`, `SDR_RECORDED`, and the storage `ISSUED` |
| `A2 §3.3` | Topic C — Cancellation Statements (Claims) |
| `A2 §3.4` | Topic D — Governance |
| `A2 §3.5` | Topic DID — Issuer identity |
| `A2 §3.6` | Topic R — Regulatory (created at the Stage-1 key ceremony) |
| `A2 §4.2` | Enqueue (DB-first) — issuance is the worked example |
| `A2 §4.2.1` | The aggregation worker — who calls `IssueGCBatch`, with which `(device, hour)` |
| `A2 §4.3` | PublishWorker (idempotent, capped backoff, never drop) |
| `A2 §4.4` | StartupRecovery (crash safety — runs before serving traffic) |
| `A2 §4.5` | Authority-account activation (BR-ID-05) |
| `A2 §8` | Revocation |
| `A2 §10` | Mirror-Node verification (audit without any Carboni API) |
| `A2 §10.1` | The open verifier — the file and a public mirror, nothing of Carboni's |
| `A2 §10.2` | Ownership — who held a cited range when it was retired |
| `A2 §10.3` | The claims census — every claim is a step or a limit |
| `A2 §11` | The producer-side evidence bundle (BR-CBAM-03) |
| `A2 §11.1` | Produced once, archived, served byte-identical |
| `A2 §11.2` | The container — one canonical JSON document, pre-images inlined as objects |
| `A2 §11.3` | The canonical serialization — and the golden vector |
| `A2 §11.4` | The signing key |

## A3 — Matching and cancellation statements

| Identifier | What it names |
|---|---|
| `A3 §2` | Matching framework (declared on every request and statement) |
| `A3 §3.2` | Matching score (EnergyTag Matching Standard V1) |
| `A3 §3.5` | Atomicity and anchoring |
| `A3 §3.7` | Zero-match requests |
| `A3 §3.8` | The compensating statement (BR-MAT-09) |
| `A3 §5` | Storage colouring — SCR / SDR |
| `A3 §6.1` | Canonical JSON (source of truth) |
| `A3 §6.3` | Verification |
| `A3 §6.4` | Template modes (PDF render) |

## A4 — API reference: every route, its request, its answers and its error codes

| Identifier | What it names |
|---|---|
| `A4 §1` | Authentication & authorization model |
| `A4 §1.4` | Public endpoints |
| `A4 §3.3` | Cancellations & statements |
| `A4 §4.1` | The canonical GC DTO — `GET /v1/gc-batches` and `GET /v1/gc-batches/{id}` |
| `A4 §4.1a` | The certificate's verification file — `GET /v1/gc-batches/{id}/verification-file` |
| `A4 §4.2` | `POST /v1/cancellations/preview` → `POST /v1/cancellations` |
| `A4 §4.5` | The remaining documented bodies |
| `A4 §5.3` | Ingest rules (enforced server-side) |
| `A4 §5.4` | `POST /v1/meter-batches/corrected` — submit a corrected re-read |

## A6 — Security, key management and operations

| Identifier | What it names |
|---|---|
| `A6 §1` | Key inventory and custody |
| `A6 §1.1` | User-key envelope encryption (Phase 1–3) |
| `A6 §1.2` | Platform service key — 2-of-2 co-signing (MAINNET PREREQUISITE) |
| `A6 §1.3` | ERA threshold key |
| `A6 §1.4` | Operator key custody — chosen at admission |
| `A6 §1.5` | Break-glass authorizers (FIDO2 / YubiHSM) |
| `A6 §2.3` | The open verifier's origin |
| `A6 §5` | Data retention |

## Business rules

| Identifier | What it names |
|---|---|
| `BR-CBAM-03` | The producer-side evidence bundle is self-contained and states its own limits |
| `BR-DEV-03` | Accreditation is resolved as the act in force at the time being certified — never as a current-state read |
| `BR-DEV-04` | Readings are validated per `(device, direction, interval)`, not against a single chronological high-water mark — so a weekly-pull or otherwise late batch is accepted out of order |
| `BR-DEV-06` | The operator's declaration is translated into Carboni's verdict before any computed check runs, and it is the only writer that reads `quality_flags` |
| `BR-GC-04` | Issuance is automatic; availability is regulator-gated |
| `BR-GC-12` | Revocation: an anchored, non-terminal batch (`ISSUED` or `AVAILABLE`) may be REVOKED by an EgyptERA order (reason enum: `METER_TAMPER / DEVICE_DEREGISTERED / REGULATORY_ORDER / DATA_ERROR / EXCLUSIVITY_BREACH`) |
| `BR-GC-14a` | Self-consumption issuance — a wholly self-consuming site issues against its own metered generation |
| `BR-HCS-06` | Open verification |
| `BR-MAT-11` | Consumption-side single-claim (mechanical) — two invariants, not one |
| `BR-STR-03` | Colouring a Grid Storage SCR requires cancelling GCs from the same grid_zone with `production_hour == SCR charge_hour`, volume ≥ SCR `energy_in_wh` |
| `BR-STR-04` | Behind-the-Meter storage colours by retiring the site's OWN certificate |
| `BR-STR-05` | The efficiency derate is applied exactly once, on the output side |
| `BR-STR-06` | Storage losses are recorded on the SDR as `loss_wh = Σ allocated_wh − energy_out_wh` — charge-side Wh drawn in, less measured Wh discharged out, i.e. the real round-trip loss — and are not certificated |
| `BR-STR-07` | An SCR may serve multiple SDRs across hours and an SDR may draw on multiple SCRs, so each pairing is recorded in `storage_allocations(scr_id, sdr_id, allocated_wh)` |

## User stories

| Identifier | What it names |
|---|---|
| `US-11a` | Declarant's Verifier Checks an Evidence Bundle (Role: Public / CBAM verifier) |

## Architecture decision records

| Identifier | What it names |
|---|---|
| `ADR-009` | `record_hash` binds a frozen, archived pre-image, not a live row |
| `ADR-011` | Trust model & long-horizon verifiability |
| `ADR-015` | A meter correction spans a period, with per-hour effects in a child table |

## Decision-log entries

| Identifier | What it names |
|---|---|
| `E6` | Stay on the Hedera public mirror for the pilot; re-check retention with Hedera at pilot exit and decide self-hosting then |
| `E159` | The public verify routes return verdicts only |
| `E171` | The account-key hold covers Topic A, and the server checks its key against a pending genesis |
| `E179` | A statement's canonical bytes are filed by the act that signs them, and the Topic C step reads them back |
| `E224` | The storage unit is built: a blocked discharge draws on nothing, the SD-GC's `ISSUED` names its discharge in place of source readings, and its attributes are inherited only where its charges agree |
| `E243` | A buyer whose retired range a later correction found unsupported is told, live, with the remedy's state |
| `E250` | The compensating statement is built, with five silences ruled and one transaction per remedy |
| `E264` | A voided SD-GC's draw keeps the charge behind its retired part |
| `E303` | An operator's key custody is chosen at admission and frozen per key interval; a `CARBONI` operator's key is its own Vault Transit key, which its gateway and the console sign with; every operator-signed act is a step-up act; and a key is… |
| `E310` | The open verifier: certificates, statements and evidence bundles verified from the holder's file and a public mirror, against a pinned trust root, by one implementation the registry shares; the bundle PDF opens on a human summary |
| `E312` | The evidence bundle is served as JSON only; its human view is the open verifier's |
| `E329` | Topic A carries an operator-signed head: the batch's energy, span, network, kind and an hourly root, each hour's leaf marking its flagged intervals |
| `E332` | A fence re-read showing export in a self-consumed hour restates that hour's self-consumed certificates to zero; only outside-certificate retirements unwind, last first |
| `E333` | A certificate voided after it coloured a battery leaves its colouring cancellation standing; the effect is netted at its producer and disclosed, never cascaded |
| `E334` | The exclusivity term goes on Topic D: an acceptance event and an end event, a second anchor column, the issuer waiting for the term's anchor, and walk step W17 in place of limit L5 |
| `E336` | The open verifier holds Topic R to EgyptERA's own Hedera account and Topic DID to the platform admin key, both read from the ledger |
| `E337` | A run on Hedera's own mirror, named by a host list compiled into the verifier, is a normal pass that says no second source witnessed it; any other unwitnessed mirror exits 3; the page takes a witness file |
| `E339` | Every root whose proof reaches a holder is salted: Topic A's hourly leaves from a batch secret drawn fresh per send and kept only in the archived readings document, the correction effect leaves from independent salts kept only in the… |
| `E341` | A storage certificate is walked from the ledger whole: its readings, its inputs' colouring cancellations and holders, its voided inputs disclosed; the mint waits for every anchor the walk reads; the CBAM bundle carries the chain |
| `E346` | A scheduled message's running hash is recomputed at the instant of the schedule act that executed it, read from the ledger |

## Open questions

| Identifier | What it names |
|---|---|
| `#9` | How the regulator's periodic approval runs: its cadence, the signing handshake on Topic R, and the key ceremony |
| `#25` | What a verification verdict may be said to show for CBAM purposes |
| `#48` | Whether a natural person's entity code may be published, and what a public verification may show |
| `#49` | Whether a tamper-flagged device-hour can ever be cleared, and by whom |
| `#53` | Which rung, source, unit and validity apply to a grid emission factor the regulator publishes |
| `#58` | How a consent record is dated relative to the moment consent was given |
| `#64` | The wording of the statement PDF and of what verification proves |
| `#69` | What registration data a device's Measurement Body may see before the owner consents |
| `#70` | Whether a statement PDF carries a signature under a certificate that document viewers trust, and whose |
