> Derived from the Carboni specification (quoted spans' digest sha256:5f92d58f587d88050de147109256ec2c8b60e209045e1d35f0c44ff5be547876); where they differ the specification governs; this guide is not normative. Generated from the specification — do not edit by hand. A path a quoted rule names (`cmd/verify`, `tests/design/…`) is a file of the registry's own repository, and an identifier it cites (`A6 §1.3`, `E337`, `#25`) is listed in SPEC-REFERENCES.md.

# Verifying a Carboni certificate, statement or evidence bundle

This guide collects, in one place, the rules an auditor or a declarant's verifier needs to check a Carboni artefact
without Carboni: from the file the holder handed over, a public Hedera mirror node, and the deployment's trust root.
Each rule below is quoted from the specification, unchanged; a harness check fails whenever a quotation differs from its
source. The open verifier, the module this guide ships with, is the same rules as code.

## The open verifier: what it reads, what it proves, and what it cannot

### 10.1 The open verifier — the file and a public mirror, nothing of Carboni's

A verdict on a certificate, a statement or an evidence bundle is computable by anyone from three inputs: the holder's
data (its verification file, a statement PDF's attached signed record, or an evidence bundle), a Hedera mirror node's
REST API, and a **trust root** (below). No Carboni route, database, archive or credential is read, and every item of the
holder's data is held to the ledger before it is used (§10's principle). The open verifier (`github.com/CarboniBank/green-verifier`, A6 §2.3) is that computation (BR-HCS-06). It shares its primitives — JCS,
multibase, `versionTime` resolution, the statement and bundle hashes, the Merkle construction — with the registry's own
gates, so the rule a third party checks is the rule the registry enforced, not a second rendering of it.

**The trust root.** One canonical JSON document per deployment:

```json
{ "sv": 1, "scheme_id": "…", "network": "testnet", "issuer_did": "did:hedera:testnet:z6Mk…_0.0.11125615",
  "topics": { "A": "0.0.…", "B": "0.0.…", "C": "0.0.…", "D": "0.0.…", "DID": "0.0.11125615" },
  "topic_r_genesis": "0.0.…", "era_account": "0.0.…", "era_custody": "PLACEHOLDER",
  "mirrors": [ "https://testnet.mirrornode.hedera.com", "https://…" ] }
```

- `topics` are the deployment's platform topic ids (§1).
- `topic_r_genesis` is the epoch §3.6's chain starts from.
- `era_account` is EgyptERA's threshold account (§4.5).
- `era_custody` ∈ `PLACEHOLDER | ERA` states whether the ERA-custodied shard is EgyptERA's or the demonstration
  stand-in (A6 §1.3).
- `mirrors` are the mirror base URLs the verifier reads. The root is published and pinned in every verifier, so each
  is a public endpoint that carries nothing secret: `https`, no userinfo, query, fragment or path, and a public DNS name
  — never an IP literal or a private-network name. **The root names every independent mirror that serves the topics' messages,
  each once** — one base URL named twice in any spelling is refused, since a mirror cannot witness itself. No root is
  required to name two until a second usable source exists. A local node's root names its loopback mirror. **Which
  mirror is Hedera's is not the root's to say:** the root is the registry's document, so the verifier carries its own
  list of Hedera's public mirror hosts, compiled in, per network (`trustroot.HederaMirrors`: testnet, mainnet and
  previewnet). How a run on each kind of mirror ends is the mirror line's rule below (decision-log E337).
  The registry's root names the network's public mirror, or the deployment's `CARBONI_PUBLIC_MIRROR_URL` held to the
  same rule at startup; never the mirror its own verdicts read (`HEDERA_MIRROR_URL`), which is an operational value and
  may carry credentials or name a private endpoint.

Its hash, `trust_root_hash`, is `sha256:` + the lower-case hex SHA-256 of its JCS bytes (§2). The verifier prints the
root's hash first on every run, beside its own build. The root is the one input the verifier takes on trust, and saying
so is the point: it fixes *which* topics are the registry's. The file cannot fix that, because a file that names its
own topics and its own DID asserts its own authority. The verifier refuses before any check:
- a root whose `network` is `mock` — no mirror holds a mock's messages (`TRUST_ROOT_MOCK`). Only a demonstration build
  of the verifier (Go build tag `demo`), which is never shipped, accepts a mock root: it reads the mock worker's
  loopback mirror and compiles that loopback host in as the mock's mirror, so the mock walks run the same checks. A test
  holds that the shipped build refuses the mock root;
- a root whose `issuer_did` does not end in `_` + `topics.DID` (§3.5's identifier shape, the key segment matched as an
  opaque string), or a file whose `issuer_did` is not the root's (`TRUST_ROOT_MISMATCH`);
- an anchor on a topic id the root does not name, except a Topic R epoch reached from `topic_r_genesis` by §3.6's chain
  (`ANCHOR_OFF_ROOT`).

The registry derives its trust root from its configuration at every read — the topic ids and network it publishes on,
its mirror, the anchored DID genesis, Topic R's genesis epoch and EgyptERA's account, and `era_custody` from the ERA
shard's configured custody — and never stores it, so the root it names cannot drift from what it publishes on. At
startup the server holds the configured DID topic to the anchored DID genesis and refuses to start when they differ;
before the genesis is anchored there is no root, and the registry names none. It serves the root, with its hash, in
`GET /v1/public/schemes` as `trust_root` and `trust_root_hash` (A4 §4.5), as a convenience the verifier never reads.
Whether EgyptERA publishes the same values in its own instrument is open question #9 (h).

**Key resolution from the mirror alone.**
- *Issuer key:* read every message on `topics.DID` in consensus order. Each version's interval runs from its
  **consensus timestamp** to its successor's. Take the assertion key of the version in force at the artefact's
  consensus timestamp. This differs from the act-stamped interval (§3.5) only on a window that contains no artefact,
  by §3.5's ordering rule, so mirror reconstruction gives the same key. Each version's envelope `actor_sig` verifies
  under that version's own assertion key (§3.5's self-signature). The archived pre-image is not needed: the payload *is*
  the document. **Who can write the DID topic is checked before any version is believed**, because a self-signed version
  verifies for whoever posts it: the topic's `submit_key` and `admin_key`, read from `GET /api/v1/topics/{id}`, must each
  be exactly one Ed25519 key, the platform admin key §1 gives Topic DID, which is the key the mirror serves as Topic A's
  `admin_key` (§1 gives Topic A the same key, and the root fixes Topic A). Another key, no key, a threshold list or a
  Topic A naming none FAILs every line resting on the issuer key, by name (decision-log E336). Both are read as the mirror
  serves them at the run: a rotation and back between two versions is not visible here, and is what §1's monitor of every
  topic's keys alerts on.
- *Account keys* (operator on Topic A, consumer attestation, ERA on Topic R): the `ACCOUNT_REGISTERED` /
  `ACCOUNT_KEY_ROTATED` events on `topics.D` whose `entity_id` names the actor, each verified under the issuer key in
  force at its own consensus. Pick the interval containing the artefact's consensus timestamp (§3.4). An interval whose
  event states no `key_custody`, or sits at another Topic D `sv`, resolves no key: what rests on it FAILs, by name
  (§2, §3.4). A bundle's ingest node states the operator's key custody, held to the `key_custody` that interval's event
  records: a different value FAILs the node. A key resolved this way verifies for **one account only**: where another
  account's issuer-signed `ACCOUNT_REGISTERED` or `ACCOUNT_KEY_ROTATED` on `topics.D` carries the same key, at any
  time, the key names no account and every line crediting a signature under it FAILs, naming the other account (§2).
- *Topic R:* walk `TOPIC_R_SUCCESSION` on `topics.D` from `topic_r_genesis` (§3.6, its limb predicates included).
  Each epoch's `submit_key`, as the mirror serves it, must be the KeyList its succession registers, every member
  required: a key the registry's shard could satisfy alone, a list naming another key, or no key served FAILs every
  line resting on Topic R, by name. **That KeyList must be EgyptERA's own, as Hedera states it, not as the registry
  does** (decision-log E336): the key of the root's `era_account`, read from `GET /api/v1/accounts/{id}` as of the
  succession's consensus instant (`timestamp=lte:`), must name the same Ed25519 members with the same threshold as the
  epoch's `submit_key`. So a registration on Topic D naming a key EgyptERA's account does not carry — an
  `ACCOUNT_REGISTERED`, a rotation or a succession, each signed by the registry's own issuer key — FAILs every line
  resting on Topic R, and EG-ERA's registered key, required to be a member of the epoch's KeyList, is held to the
  account through it. **The epoch has no `admin_key`**: one could rotate its submit key, and Topic R is created with
  none (§1, A6 §1.2). **A succession carries a limb that verifies:** at least one of `era_continuity_sig` and
  `order_hash`, the instrument limb where §3.6 requires it (`GENESIS`, `SHARD_COMPROMISED`), and an
  `era_continuity_sig`, where present, verifying under EG-ERA's registered key in force at the succession's consensus,
  that key a member of the predecessor epoch's KeyList — so the signature comes from a shard of an epoch EgyptERA's
  account already carried. The instrument limb is a hash of an instrument this verifier does not hold, so it is checked
  for presence only, and what it binds is the registry's word. **An honest `SHARD_LOST` succession fails here until
  EgyptERA's account carries the new KeyList:** a 2-of-2 account that has lost a shard cannot sign its own key update,
  so the successor epoch and every line on it FAIL, naming the account, unless the account was re-keyed by the
  succession's instant or a trust root pinning a successor account is supplied. The rule is what makes the regulator's
  signature checkable against the regulator's own account; that the recovery then needs EgyptERA's account re-keyed or
  replaced is the cost, and how that recovery runs is open (roadmap, *A lost ERA shard and EgyptERA's account*). An accreditation act's record
  (a bundle node's pre-image) is credited to EgyptERA only for what its signed payload states — the identity, status,
  effective date, evidence hash, order and supersession must agree, and the record's `era_signature` must be the
  anchored `actor_sig`; the device and facility it names as registry UUIDs are the registry's record, and B6 says so.

**Mirror completeness.** Every scan reads a **stretch**: one topic from its first message, every message after it, in
pages of the mirror's largest `limit`, read once per run and shared by every line that rests on the topic. A line about
an instant reads the stretch from that instant; the stretch itself always starts at message 1, so its start needs no
witness. Four checks hold a stretch to the ledger:
- **continuity:** `sequence_number` is contiguous from 1 to the stretch's last message;
- **running hash:** each message's `running_hash` recomputes (SHA-384, running-hash version 3) from the previous one and
  the message's `payer_account_id`, topic, consensus seconds and nanos, sequence number and the SHA-384 of its bytes —
  every input a required field of the mirror's topic message, save a scheduled message's instant (below). The digest is
  taken over the consensus node's serialized form of those inputs, which the reference docs list but do not encode: a
  Java object stream whose two 48-byte values are serialized byte arrays and whose integers are big-endian block data
  (reference library, *Hiero Consensus Node source*, with the recomputed vectors). The first message follows 48 zero
  bytes. A message stating another running-hash version fails this check by name.
  **A scheduled message's instant.** A message submitted by a HIP-423 schedule — every Topic R message — commits in its
  running hash to the consensus instant of the transaction that executed the schedule, the `SCHEDULESIGN` or
  `SCHEDULECREATE` that supplied its last signature, not to the instant the mirror serves for the message: the node
  hashes its submit handler's `consensusNow`, a scheduled submit is a child dispatch built with its parent's
  `consensusNow`, and each record of the stack is stamped afterwards at the parent's instant plus its place in the stack
  (hiero-consensus-node at `51e42c3d`: `ConsensusSubmitMessageHandler.updateRunningHashAndSequenceNumber`,
  `DispatchHandleContext.dispatch`, `ChildDispatchFactory.createChildDispatch`, `SavepointStackImpl.buildHandleOutput`).
  So where a message does not recompute at its served instant, the reader asks the mirror how it executed: its
  transaction record at that instant (`GET /api/v1/transactions?timestamp=`) must be the successful submit to that
  topic, `scheduled: true`; the nearest successful `SCHEDULESIGN` or `SCHEDULECREATE` among the ten records before it
  (`timestamp=lt:`, newest first) must name a schedule (`GET /api/v1/schedules/{id}`) whose `executed_timestamp` is
  exactly the message's instant and which does not wait for expiry; that act's consensus instant must be exactly one
  nanosecond before the message's served instant — the scheduled submit is the first record its trigger dispatches, so
  the node stamps it at the trigger's instant plus one — and after the previous message's instant; and the running
  hash must recompute at that act's instant. The hash then authenticates the trigger's instant, and the rule the
  served one, so every line resting on the message's consensus instant rests on an authenticated instant and the
  mirror chooses neither. Anything short of that — a record that is not scheduled, a trigger at any other instant, a
  schedule executed at another instant or waiting for expiry, a mirror that cannot answer, a hash that recomputes at
  neither instant — breaks the stretch. Given more than one mirror, each must place the message alike;
- **end witness:** the last message's running hash equals one obtained independently — from a second mirror the trust
  root names, that same message with the same running hash and no message after it; or, on the command line, the
  topic's sequence number and running hash from a consensus node's `TopicInfoQuery`, paid by the reader's own account
  and given as a witness file (`carboni-verify --witness`; `scripts/hedera topic-info` writes one), in which case the
  stretch ends at that sequence. A mismatch is `FAIL MIRROR_DISAGREES`. A second source that does not hold the end
  yet, or holds a message past it, is `UNVERIFIABLE`: a state that clears. **With no second source and no witness file
  the stretch ends at the mirror's last message, unwitnessed**, and the run says so on its mirror line (below). The page
  takes the witness file too, as an optional upload, and a witnessed run reaches the same pass on the page as on the
  command line;
- **whole:** a stretch is read to its end. There is no cap: a stretch is read whole, or it is a horizon.
- **every message read:** a message that is not an envelope of §2's shape — not JSON, or an `sv` that is not an integer, or a required member missing — is `MALFORMED`: invalid, named with its topic and sequence, and never skipped. A stretch through one decides nothing, so every line resting on it FAILs.

**A fetch is the stretch's message.** A message read alone by its sequence (P3, P4, a cited anchor) is judged only as its
topic's witnessed stretch holds it: the fetched copy equals the stretch's in its bytes, consensus instant, payer and
running hash, or the read is `MIRROR_DISAGREES`; a message past the stretch's witnessed end is `UNVERIFIABLE` until the
witness reaches it.

**The mirror line.** Every run that reads a mirror prints, in every format (the command line's text, its `--json`, the
page and the page's printed run), one verdict line, step `MIRROR`, naming the mirror the stretches were read from and
what witnessed their ends (decision-log E337):
- **witnessed** — by a second mirror the root names, or by the reader's `TopicInfoQuery` witness file: `PASS`, naming the
  witness;
- **a mirror compiled into the verifier as Hedera's, unwitnessed**: `PASS`, the line reading *"read from Hedera's public
  mirror ‹host›; no second source witnessed it"*. Hedera's mirror is not the registry, and the registry cannot make it
  lie; what rests on a message being absent, or on order and time, rests on Hedera's operation of it, and the line says
  so. The run exits `0`;
- **any other mirror, unwitnessed**: `PASS_ON_RECORD`, the line naming the mirror as one only the registry's trust root
  names, so the run exits `3`. A local node's loopback mirror is such a mirror: its walks give the witness file.

**A stretch Hedera's mirror served without running hashes.** Should a compiled-in mirror serve a message with no
`running_hash` (the mirror's block-stream importer stores a message so when the block stream lacks the value; the
reference library's *Block streams and running hashes* holds the sources), the stretch passes on continuity and the
compiled host from that message on: each later running hash has no checked predecessor and is not recomputed, and a
second `MIRROR` line, `PASS`, reads *"Hedera's mirror served no running hash for this stretch"*, naming the topic and
the first such message. The run still exits `0`; never `UNVERIFIABLE` by default. On any other mirror a message with no
running hash breaks the stretch (`FAIL`). Where the reader gives a witness file, the end is compared as above, and an
end message served with no running hash is `FAIL MIRROR_DISAGREES`, since the witness states the hash the mirror did not
serve (decision-log E337).

A stretch is **finished** only when a stated rule closes it. Otherwise its line is a **horizon** — *"none up to consensus T
(message N)"* — and names the topic, the first and last consensus and the messages read. The registry's mock computes
real version-3 running hashes and serves its ledger in the mirror's shape, so an omission, an alteration and a
renumbered, re-hashed stretch planted on one read of it are each caught against a second read. The mock worker keeps its
ledger in a file (`CARBONI_MOCK_LEDGER_FILE`) and reads it back at start, so a stretch through a worker restart reads
whole, and it serves the ledger on a loopback address in the mirror's shape (`CARBONI_MOCK_MIRROR_ADDR`) for the
demonstration build of the verifier: two stand-ins honoured only on the mock, refused on every network and listed as
stand-ins (roadmap, *The mock's mirror*).

| Proof | Topic | Stretch | Closed by |
|---|---|---|---|
| **P1** Topic R chain | R | genesis → the carrier | finished: the carrier's own consensus |
| **P2** keys, DID, rule-set parts, registrations, accreditation acts | DID, D, R | topic start → the artefact's consensus | finished |
| **P3** a statement's anchor | C | its stated anchor | a fetch, not a scan |
| **P4** a statement's `CANCELLED` events | B | the named sequences | a fetch |
| **P5** present status (W10) | B | `ISSUED` → now | **horizon** |
| **P6** corrections and compensations | D | the hour → now | **horizon** |
| **P7** the hour set (W7, W13) | A, B, D | the hour → now | **horizon**: a correction's supplement can issue for an old hour after the window (A1 §5) |
| **P8** ownership (S6b) | B | `ISSUED` → this `CANCELLED` | **finished**, by §10.2's rule |
| **P9** storage conservation (W11.6) | B | the earliest anchored charge record of each device-hour drawn on → this `SDR_ALLOCATED` | finished: ledger order decides |

At pilot size every run is a full run in the browser. At national size P5, P7 and P8 run to about 10⁷ messages; a
command-line run with a local index serves that, and neither the index nor any quick mode is built (roadmap, *The open
verifier at national scale*).

**The verdict vocabulary:**
- **`PASS`** and **`FAIL`**;
- **`UNVERIFIABLE`** — the input is not on the ledger yet, for example a message the mirror does not hold yet. A state
  that clears;
- **`INCOMPLETE`** — required data is missing from what the holder supplied. The line names the item and where the holder
  obtains it. Withheld data never passes;
- **`PASS_ON_RECORD`** — a pass whose last part rests on the registry's record rather than the ledger; the line names that
  part and the gap (L12, L17). It is never a plain `PASS`, and a run holding one exits `3`, never `0`;
- **`UNDETERMINED`** — only on a run the reader chose to make offline: with no network the verifier still checks the
  hashes and signatures of what it holds, and says the ledger steps were not run.

By precedence: exit `1` means any FAIL or any INCOMPLETE; `2` means neither, but at least one UNVERIFIABLE or
UNDETERMINED; `3` means none of those, but at least one `PASS_ON_RECORD`; `0` means every line is a plain `PASS`. The output
names the outcome and counts the lines on the registry's record. An on-record pass is never `0`, which a script reads as a
full ledger pass, nor `2`, which clears on a later run. A refusal before any check exits `1` and names its code. `cmd/verify` states `PASS`, `FAIL`, `UNVERIFIABLE`
and `UNDETERMINED`, and every line it composes from the database says "the registry's record".
Every verdict line is composed by the verifier. Text the file supplies — a name, a standing sentence, a figure quoted
into a line or the summary — is printed through one sanitiser, which shows every control character, line separator and
bidirectional formatting character as a visible `\u` escape and leaves every script as written, so a file cannot start
a line, erase one or reorder what follows. The page sets that text as text, never as markup, each value in its own
bidirectional isolate.

**The certificate walk.** Its input is the holder's verification file, or one certificate's data inside a statement PDF's
attached record (A4 §4.1a), with the mirror and the trust root. A statement walks each cited certificate **once** (a
visited set), and so does a storage walk.

| Step | Check | Source |
|---|---|---|
| **W1** | the Topic B `ISSUED` names `gc_id` and `record_hash`, signed under the issuer key in force at its consensus (§10 steps 1–2) | mirror (B, DID) |
| **W2** | the pre-image re-hashes to `record_hash` at the current `sv`; its own identities hold (`volume_wh = serial_end − serial_start + 1`, `production_interval_end` one resolution after `production_hour`); the echo equals it (step 6) — a storage certificate's echo carries `source_readings` null, its discharge being its source (§3.2.1) | data + mirror |
| **W3** | each `source_topic_a_seqs` member is a Topic A head of the certificate's meter (§3.1), its `actor` and `operator_id` the operator **the device's `DEVICE_REGISTERED` names** (`operator_account`), its `network` the trust root's, signed over the document `{sv, topic, payload}` under that operator's key interval in force at the batch's consensus (step 3). The line prints the interval's custody and what the signature proves under it (§3.1, *What it proves, by custody*). A registration naming no operator, with a Topic A batch for that meter, FAILs: the registration names no signer, so no batch of the device can be the door's; a signature over the bare readings hash, or by another account, FAILs | mirror (A, D) |
| **W4** | the `gc_id` segments against the pre-image, its echo and the device's registration; the pre-image's `source_reading_from` and `source_reading_to` name the meter's export intervals inside the hour; and the hour lies in each source batch's signed period (step 4). That each batch is the operator's is W3's, and that its leaves measure the hour is W7 (a)'s | data + mirror |
| **W5** | the covering `POLICY_VERSION` and its parts; `params_hash` and `rules_hash` recompute; `expires_at` and `matching_resolution` are the version's; `policy_version_id` is the version whose nonce the envelope carries; the version's `scheme_id` is the trust root's (the pre-image's `scheme_id`, the scheme's row key, is L13); `issuing_body_id` is the `account_id` of EG-ERA's anchored `ACCOUNT_REGISTERED` (step 5) | mirror (D) + data |
| **W6** | the frozen device attributes equal the device's signed `DEVICE_REGISTERED`: technology, capacity, commissioning date, zone, coordinates — for a storage certificate, its battery's zone and coordinates, its technology, capacity and commissioning date being the production attributes it inherited, which W11.7 holds to its inputs, and its dissemination level the battery's own, derived from the battery's topology (a fact about the discharge, never inherited; EECS C3.7.1 (a)(iv)) — a `SELF_CONSUMED` one held at W13 to the point meter's signed zero export for the discharge hour, clause (j) applied to the battery; its nonce derives from the pre-image's `device_id`, and the facility's `FACILITY_REGISTERED` nonce from `facility_id`, whose `country_code` is the pre-image's. **(f)** an ordinary certificate's device is not `STORAGE`; **(h)** the echoed `meter_position` is not `SUBMETER_GROSS`; `production_gross_net` and `dissemination_level` follow from the echoed position and topology (A1's derivation). The echo carries the connection point, so the walk needs no device pre-image | mirror (D) |
| **W7** | **(a)** the `READ` heads of the meter, `EXPORT`, whose period overlaps the hour, each signed as W3 requires and no two over one span: their leaves for the hour, carried in the holder's `topic_a_leaves` with their inclusion proofs (A4 §4.1a) and re-hashed to each `hours_root`, sum to at least the issued volume (step 7); a `REREAD` head is never summed. Every marked interval among them needs the operator-signed clearing that names it, anchored before the `ISSUED`, or the hour FAILs (§3.1, *The marks*). A supplement's volume is its correction's figure (W9), so its line holds the leaves to their signer and root and not the volume to their sum. **(i)** BR-GC-04(i)'s disjointness over the point's devices found by the echo: a device **at** the point clashes with every device at it, and two submeters do not. A horizon (P7) | mirror (A, B, D) |
| **W8** | the release: the period root or the late root, and the chain of late windows (steps 8, 8b, 8c) | mirror (R) + proof |
| **W9** | corrections: each `METER_CORRECTION` naming the meter and hour; a supplement's correction (nonce from `correction_id`); a withdrawn range's leaf under `effects_root`, re-hashed from the carried leaves (step 9) | mirror (D) + data |
| **W10** | present status: `REVOKED`, `WITHDRAWN`, `EXPIRED` naming the batch. A `REVOKED`'s `authorization` resolves to an EG-ERA-signed Topic R `REVOCATION_ORDER` for this `gc_id`. A horizon (P5) | mirror (B, R) |
| **W11** | a storage certificate: W11.1–W11.8 below, in place of W3 and W7; an ordinary certificate whose pre-image names a `storage_tag_ref` FAILs W11.1 | |
| **W12** | **accreditation (BR-GC-04(c))**: the facility's and the device's Topic R acts, with their Topic D mirrors, contain the production hour, combined under W5's `accreditation_model`; a restriction at either level refuses. **Judged by what was anchored when the certificate was issued:** only acts whose Topic R consensus precedes the `ISSUED` count, because the issuer mints only on an anchored act (§4.2.1), so a certificate whose covering act anchored after its `ISSUED` FAILs. An act anchored after the `ISSUED` that reaches back over the hour, such as a suspension dated back, prints a disclosure line and the verdict stands: EgyptERA's remedy for a certificate is its revocation order (§8) | mirror (R, D) |
| **W13** | **self-consumed (BR-GC-04(j))**: the point's own meter, found by the echo, anchored the hour with zero EXPORT on Topic A. Its `READ` heads over the hour are held as W7 (a)'s are, to the operator that meter's `DEVICE_REGISTERED` names; together they cover the hour, each anchored before the certificate's `ISSUED`, and their leaves for the hour, carried with their proofs, sum to zero. A marked interval needs its clearing before the `ISSUED`, as in W7 (a). A batch on the meter that is not so signed, a non-zero leaf, a gap in the hour or a fence anchored after the `ISSUED` FAILs, since issuance reads the fence anchored for the whole hour before it mints (§4.2.1); an uncarried leaf is `INCOMPLETE` | mirror (A, D) After a fence correction on the point's own meter (`SITE_EXPORT`, A3 §3.8) the line prints that correction against the hour, citing its `METER_CORRECTION`, and never proves the hour's zero from the overturned leaf (decision-log E332) |
| **W14** | emission factor: on the grid rung, the pre-image's figure, rung and source are the anchored Topic D factor in force at the `ISSUED`'s consensus (`PASS`), or an earlier anchored factor (`PASS_ON_RECORD`, printing how long before the `ISSUED` its successor anchored: L17); a factor never anchored, or anchored after the `ISSUED`, FAILs (§10's grid-factor rule). `ACTUAL_*` is printed as the producer's figure (L10) | mirror (D) |
| **W15** | the window (W5's rule set's `late_issuance_window_days` from `production_hour`): `issue_date` is on or before the `ISSUED`'s consensus date and not before the production hour's date, or FAIL; outside a supplement each source batch `source_topic_a_seqs` names is a `READ` `EXPORT` head of the certificate's meter, or FAIL, and `issue_date` is also not before the UTC date of the latest Topic A anchor among them, because the mint requires the hour's readings anchored (§4.2.1) — an earlier `issue_date` FAILs naming both dates, assuming the registry's clock is not behind consensus across a midnight; the consensus inside the window is `PASS`; the consensus after it with `issue_date` inside it is `PASS_ON_RECORD`, the line stating how long after the window the anchor fell (L12); both after it FAIL. A supplement's consensus is after its correction's `METER_CORRECTION` anchored, since it is minted from it (§4.2.1), with the same `issue_date` rule; nothing bounds it above, and its use is bounded by `expires_at` from the original hour (A1 `gc_batches`) | mirror |
| **W16** | lineage: a replacement's predecessor revocation-order pre-image, carried, re-hashes to its Topic R `REVOCATION_ORDER`, names the `gc_batch_id` the replacement's `reissued_from_gc_batch_id` states, and precedes this `ISSUED`; the predecessor is walked W1–W10 once | mirror (R) + data |
| **W17** | **exclusivity (BR-GC-04(e))**: the facility's exclusivity term in force at the production hour. Its `EXCLUSIVITY_ACCEPTED` names the certificate's facility, states a start at or before the hour, and **anchored before the certificate's `ISSUED`**; no `EXCLUSIVITY_ENDED` naming that acceptance states an end at or before the hour. A term anchored after the `ISSUED` FAILs, because the issuer waits for the anchor and an honest ledger holds none (§3.4). An end anchored later that reaches back over the hour prints a disclosure line, not a failure, by the rule W12 follows for a suspension dated back. That the owner accepted the term is the registry's record of the owner's act (§3.4; L18). The verification file and each certificate of a statement's record carry the acceptance as the step's pointer, `exclusivity_term` (A4 §4.1a); a file naming none is `INCOMPLETE`. A storage certificate is not walked W17: the storage pass reads no exclusivity term (decision-log E334) |

**The storage walk (W11).** A storage certificate's `ISSUED` carries `storage: {sdr_id, allocation_hcs_seq}` (§3.2.1).

| Step | Check |
|---|---|
| **W11.1** | `allocation_hcs_seq` is an `SDR_ALLOCATED` of the same `sdr_id` and `storage_device`, platform-signed; `storage_tag_ref` is that `sdr_id` |
| **W11.2** | the carried member list recomputes the `allocations_root`, the count and the total |
| **W11.3** | the `SDR_RECORDED`: the device, hour = `production_hour`, `energy_out_wh` = `volume_wh`, BR-STR-05's cap, `loss_wh`; its `status` the verdict at recording — `RECORDED`, or `BLOCKED` or `FLAGGED`, each of which gains its allocation later (§3.2.1) |
| **W11.4** | measured: for the discharge and each charge, every `READ` batch of the battery's meter in the record's direction (`EXPORT`, `IMPORT`) whose period overlaps the hour — the set §3.2.1 states — is signed by the operator the battery's `DEVICE_REGISTERED` names (W3's rule), and together they cover the hour; their leaves for it, carried in `topic_a_leaves` with their proofs, sum to at least the recorded quantity; every record's `source_readings` names the battery's meter and the least of those batches. The charges of one hour are measured together, their `energy_in_wh` summed against the hour's leaves once. Every marked interval needs its operator's clearing anchored before the record's own anchor (`SDR_RECORDED`, `SCR_COLOURED`), since the storage pass counts a cleared reading only once its clearing confirmed (§3.2.1). A record whose hour is not spelled as the canonical whole UTC hour (§2) FAILs |
| **W11.5** | each member's `SCR_COLOURED`: the device, `charge_hour` the canonical whole UTC hour (§2) and `≤ discharge_hour`, coloured, the matching type |
| **W11.6** | conservation over P9, per device-hour (A1 `storage_charge_drawn_wh`: a charge's drawn total is its device-hour's): for each hour the discharge draws on, every `SCR_COLOURED` of the battery at that hour anchored before this allocation is one group — the charges drawn on and any other record of the hour, a superseded one included — and every `SDR_ALLOCATED` of the device in the stretch, by `storage_device`, its member list carried and re-hashed; a list missing from the holder's data is INCOMPLETE, named. Each member is tied to the battery's anchored charge by its `scr_id` and its `scr_hcs_seq` together: a member naming a charge's id under another sequence, or an id the battery never anchored before the allocation, FAILs by name. At each allocation in ledger order that draws on the group, every draw on the group so far is held as the ledger stood at that allocation: whole while its discharge has no certificate anchored before it or its certificate is live there; a certificate `REVOKED` before that allocation only for its retired part, `min(allocated_wh, ceil(allocated_wh × retired_wh / volume_wh))` (A1 `storage_draw_held_wh`), `retired_wh` summed from that certificate's own `CANCELLED`s before the revocation, and a `REVOKED` whose `revoked_wh` is not `volume_wh` less that sum FAILs. A certificate re-issued over the discharge after a revocation that retired nothing is live, and its draw counts whole again (A1 `uq_gc_storage_tag`); a second certificate over a discharge whose first is live, or was partly retired before its revocation, FAILs (decision-log E264). A `WITHDRAWN` nets nothing — the registry has no act that withdraws a storage certificate, since a correction over a storage device is refused (roadmap, *A correction over a storage device's charge or discharge is refused*), so no honest ledger holds one — its draw counts whole, and where that alone makes the draws exceed a charge the line is `INCOMPLETE`, never a pass. The first allocation at which the group's held total, or any one draw, exceeds the `energy_in_wh` of a record it draws on FAILs. Only the battery's own allocations and the certificates over their discharges are read: another device's message decides nothing here |
| **W11.7** | each charge's colouring inputs re-hash to `inputs_root` and `input_wh_total ≥ energy_in_wh` (BR-STR-03's floor; the excess forfeited), one carried entry per charge; every member's Wh is its range's size and no two members name overlapping serials of one certificate, within a charge or across the charges the certificate draws on; each input range is retired for this colouring: one issuer-signed Topic B `CANCELLED`, purpose `STORAGE_COLOURING`, naming the charge's `SCR_COLOURED` and that range, anchored after the `SCR_COLOURED` and before the storage certificate's `ISSUED` (the mint waits for it, §3.2.1) — none, or two, FAILs; every input is of the charge's own hour (its `production_hour` the SCR's `charge_hour`, by the one strict hour reading) and of the battery's zone (its `grid_zone_code` the one the battery's `DEVICE_REGISTERED` states, judged by equality as S6c judges a statement's zone); a `GRID_ZONE` charge is sourced `grid`, and a `SAME_SITE` charge, sourced `facility:{device_id}`, is coloured only by that device's own `SELF_CONSUMED` certificate — its pre-image's `device_id` the one the source names, its meter the battery's registered `btm_source_device_id` (BR-STR-03, BR-STR-04; A3 §5 colouring step 2); every input states the production attributes the certificate inherited (technology, energy source, device name, capacity, commissioning date, conversion tag, government support; E224 (4)); the battery's owner (its `DEVICE_REGISTERED`'s `entity_id`) held every serial of the range at that `CANCELLED`, by §10.2's rule (form (C)), the cancellation record's `cancelled_at` between the input's release and the `SCR_COLOURED`'s consensus — the holder's data carries each record (A4 §4.1a); and each input certificate is walked W1–W16, or W11 for a storage certificate, **once**, its depth within A3 §5's cap. An input later corrected, withdrawn or revoked prints a disclosure line on that range's line naming the act: its colouring cancellation stands, the debt of a correction is netted at its producer, and the verdict is unchanged (A3 §5, decision-log E333) |
| **W11.8** | the release (W8, the late root) |

The draw a voided certificate holds, worked: `allocated_wh = 600 000` on a certificate of `volume_wh = 551 000` revoked with
`retired_wh = 100 000` cancelled before the order holds `min(600 000, ceil(600 000 × 100 000 / 551 000))` = **108 893** Wh
of its charge; the same certificate with nothing retired holds **0**; a live one holds **600 000**.

**The statement walk.** Its input is the statement document, or the PDF whose attached signed record carries it (A3 §6.4).

| Step | Check |
|---|---|
| **S1** | `statement_hash` recomputes (A3 §6.1); `scheme_id` is the trust root's |
| **S2** | the Topic C message at `hcs_anchor` carries it at the stated consensus instant; `issued_at` is at or before that consensus; the anchor's `network` is the root's |
| **S3** | the envelope's `actor_sig` and the document's `issuer_sig` verify under the issuer key in force at that instant; `issuer.did` is the root's |
| **S4** | the anchored payload's echo equals the document (§3.3's builder); `match_pct`, the totals and the per-hour rows recompute; the rows and the period agree, at the rule set's `matching_resolution` |
| **S5** | the evidence's `statement_id`, `reporting_period_start` and `reporting_period_end` are the document's own, and the consumer's attestation verifies under `consumer_account_id`'s Topic D key at that instant, so every `consumption_evidence` member is the consumer's signed statement about this statement and no other (A3 §6.1) |
| **S6** | each cited range is a Topic B `CANCELLED` naming the statement, read at its `cancelled_hcs_seq` or looked up by `gc_id` over the stretch; `total_cancelled_wh` is their sum |
| **S6b** | ownership: the consumer holds each cited range at its `CANCELLED`, by §10.2's rule over P8 |
| **S6c** | every cited certificate's `grid_zone_code` and attributes satisfy `matching_framework`, and each `per_hour_match` hour's `cancelled_wh` is made of certificates of that hour. The zone is judged by equality, which is exact while the scheme has one zone and refuses a sub-zonal framework (A3 §2); the change that adds a sub-zone anchors the zone tree on Topic D and moves S6c to lineage (roadmap, *The zone tree on the ledger*) |
| **S7** | disclosures, live, A3 §6.3's flags as far as the chain carries them: a Topic B `REVOKED` naming a cited `gc_id`; a Topic D `CORRECTION_COMPENSATED` naming the statement; a `CORRECTION_SETTLED` naming a cited `gc_id`; a `WITHDRAWN` whose carried leaves include cited serials |
| **S8** | a compensating statement's five checks (§10's statement paragraph) |
| **S9** | a cited certificate's corrections: the `correction_hour_effects` leaves the record carries re-hash to `effects_root`. S9's verdict is the worst of the cited certificates' own W9 lines — a certificate with none is `INCOMPLETE` — never a line of its own asserting them; in a bundle, whose nodes carry no leaves, it stays `UNDETERMINED` |
| **S10** | consumption measured: each `consumption_evidence.reading_batch_refs` member is a `READ` `IMPORT` head of the consumption device inside the period, signed as W3 requires by the operator its `DEVICE_REGISTERED` names, which is `consumption_meter_read_by`; for each hour of the period with consumption, the device's signed leaves for the hour, carried in the record's `topic_a_leaves` with their proofs (A4 §4.1a), are at least the hour's `consumption_wh`; `consumption_meter_position` is the echoed position; and `consumption_meter_independent_of_consumer` is `true` only where the reading party is not the consumer — A3 §6.1's first limb (its second, the roster's, is L16). The line counts the period's marked intervals cleared before the statement's Topic C consensus and those not, and states what it does not check: **whether a held interval was counted**, since a leaf carries the hour's total and not each interval's energy. **The point's ceiling (BR-GC-14a, BR-MAT-11):** where the consumption meter is a submeter at a point with its own meter, each hour's claim, `min(consumption_wh, cancelled_wh)`, is at most the fence's signed `IMPORT` leaves plus the volume of every `ISSUED` at the point's self-consuming devices for the hour anchored before the statement and not revoked by then. That is an upper bound of the registry's ceiling (no withdrawn serial subtracted, a supplement counted), so a claim above it FAILs. The line is a bound on this one statement, never the site's ceiling: other statements at the point are not visible (L9), and it says so. The record carries the point meter's leaves for the claimed hours only (A4 §4.1a). In a bundle the batches are held by their nodes (B5) and the leaves are walked from the record |
| **S11** | the Claim Verifier: the appointment in force is the verifier's latest `CLAIM_VERIFIER_APPOINTED` taking effect at or before `issued_at`, its term ending at the earliest of its own `valid_until`, its successor's `valid_from` and its anchored `CLAIM_VERIFIER_APPOINTMENT_ENDED` (§3.4), and two taking effect at one instant decide nothing; it names `claim_verifier.account_id` with its `basis`, its purposes include the statement's, and its term holds the statement's `issued_at` — the instant the registry admitted it, bounded above by the Topic C consensus as a cancellation's instant is. Where the term ends between the two, the line is `PASS_ON_RECORD`. The registry admits a verifier only on an anchored appointment, so an appointment not anchored before the statement's Topic C consensus FAILs (vectors below) |

Each cited certificate is walked W1–W16 once, from the data the record carries; a certificate whose data is not carried is
INCOMPLETE, named.

S11's verdict for each honest order and each failure, computed by the reference rule (`tests/design/ownership.py`,
`judge_s11`) and recomputed by the harness — `PASS_ON_RECORD` is a pass whose term check rests on the registry's
recorded instant:

```json
[
  {"name": "s11-in-term", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": null, "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "PASS"},
  {"name": "s11-term-ends-between", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": "2026-09-01T10:02:00Z", "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "PASS_ON_RECORD"},
  {"name": "s11-anchored-after-statement", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": null, "anchored_at": "2026-09-01T11:00:00Z"}, "verdict": "FAIL"},
  {"name": "s11-not-yet-on-ledger", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": null, "anchored_at": null}, "verdict": "FAIL"},
  {"name": "s11-before-term", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-09-02T00:00:00Z", "valid_until": null, "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "FAIL"},
  {"name": "s11-after-term", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": "2026-09-01T09:00:00Z", "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "FAIL"},
  {"name": "s11-purpose-not-covered", "statement": {"claim_verifier_account": "EG-PLATFORM", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "CBAM", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": null, "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "FAIL"},
  {"name": "s11-other-verifier", "statement": {"claim_verifier_account": "EG-0099", "claim_verifier_basis": "SCHEME_APPOINTED", "purpose": "SCOPE2", "issued_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, "appointment": {"verifier_account": "EG-PLATFORM", "basis": "SCHEME_APPOINTED", "purposes": ["CBAM", "SCOPE2"], "valid_from": "2026-06-01T00:00:00Z", "valid_until": null, "anchored_at": "2026-06-01T00:02:00Z"}, "verdict": "FAIL"}
]
```


*A bundle:* §11.3's identities, then:
- the statement walk above on `statement.document`;
- `bundle_sig` under the issuer key at the statement's Topic C instant (§11.4);
- **for every node, the message at its `mirror_seq`**: its `record_hash` equals `SHA-256(JCS(node.pre_image))`, its
  `actor_sig` verifies under the key §2 names for that topic (Topic A: the operator's key over
  the head, whose `readings_hash` must equal the pre-image's; Topic R: the EG-ERA key), and its consensus instant is
  reported;
- **set composition:**
  - every range in `statement.document.cancelled_serials` lies in exactly one `gc_batches` node (by `gc_id` and
    serials) and matches exactly one `cancellations` node;
  - every `source_topic_a_seqs` member of a `gc_batches` node has an `ingest_batches` node at that sequence on
    `topics.A`;
  - every `gc_batches` node's `policy_version_id`/`rules_hash` has a `policy_versions` node;
  - every `accreditation_acts` node's subject is a cited certificate's device or facility, and its interval contains
    that certificate's `production_hour`.

The node `checks` triples are reported as *the registry's record of its assembly checks* and are never taken as
verdicts. The verifier reads the bundle's current `sv` only, and refuses any other by name (§11.2).

**The bundle's human view is the verifier's summary.** The bundle is served as JSON only (A4 §3.3). After the verdicts
the verifier prints the bundle's summary: what it is and is not, the statement, the claim period as its frozen UTC
instants with Cairo civil time beside them, the energy and match, the certificates, the meters, the accreditation acts,
the rule set, the factors and the contract, the Claim Verifier's basis, and how to check it. One function produces it
from the file alone, each item the value of a named member, and the verdicts above it say which were held to the
ledger. A PDF is read only as a statement PDF (A3 §6.4): a PDF that carries a bundle is a `FAIL` before any check, and
nothing is summarised from it. The page prints a run through the browser's own Print, with the run's instant, the trust
root's hash, the mirrors read, every verdict line, the summary and the limits below, headed as the reader's own run and
never as a document the registry issued.

*A certificate:*
- **Given the DTO alone**, the walk is `INCOMPLETE`: the line names the verification file and the account route that
  serves it (A4 §4.1a). The registry's quick verdict on an identifier stays on its own page (A4 §1.4), labelled as the
  registry's.
- **Given the verification file** (A4 §4.1a), or the certificate's data in a statement PDF: W1–W16 above. The release
  (W8) is proven by §10 steps 8, 8b and 8c: the Topic R `SCHEME_APPROVAL` the file cites as the one that released the certificate, at
  the current `sv` and signed by EG-ERA's registered key on an epoch of §3.6's chain, its `scheme_id` the trust root's.
  The file's `root` names the root its Merkle proof is checked against.
  - Against `released_root`, the approval's own period must hold the pre-image's `production_hour`, or the step FAILs,
    so a file cannot borrow another period's root.
  - Against `late_root`, the file's `home_approval` is read from Topic R the same way. Its period must hold the hour,
    the certificate's `ISSUED` consensus must be after its cutoff, and that instant must lie in the carrier's window
    `(late_after, snapshot_cutoff]`.
  - A file with no proof FAILs as a retrospective insertion, whatever `root_membership` it states.
  - The chain check reads every `SCHEME_APPROVAL` of the scheme on every Topic R epoch reached from `topic_r_genesis`
    (stretch P1), so the file's two approvals are held to the ledger's whole chain, the home being its one link whose
    period holds the hour.

  `root_membership` is the registry's statement of the result, and it is never taken on trust: once the proof holds, the
  file's `root_membership`, `root` and its home's period and cutoff must state what the proof and Topic R established,
  or the line FAILs — a file whose statement differs is not the one the registry served. The rule holds for every member
  of every file this verifier reads: the file's own `sv`, and each pointer's `topic` and `network` (A4 §4.5's one shape),
  are held to what the walk expects, so a single member changed anywhere in a file stops it passing.

*A certificate not yet released*, waiting for the next approval or not, gets two verdicts, each true of its input.
`cmd/verify` reports step 8 `N/A` and exits `0`: it reads the registry's own record that no approval has released the
certificate, and an unreleased certificate is a state, not a failed check. The open verifier reports `UNVERIFIABLE` and
exits `2`: a file whose `scheme_approval` is `null` carries no release, so there is nothing on the ledger to verify.


**What the walk cannot prove — the limits.** Every run prints these once, in these words. How a reader may rely on a
verdict is open question #25's (CEO) for CBAM, and the page's framing sentences are #64's.

| Limit | Claim | Why the walk cannot prove it | Closable? |
|---|---|---|---|
| **L1** | a meter reading was true | the operator signed it, and who held the key is the key interval's `key_custody`; where Carboni held it, the signature is Carboni's internal control (A6 §1.4, ADR-011). No ledger can prove a reading true | no |
| **L2** | the key's custodian is independent of Carboni | same (ADR-011 §1) | no |
| **L3** | EgyptERA endorsed this one certificate | the approval is per period, by design (ADR-011 §1) | no, by design |
| **L4** | a PDF's printed pages are the registry's rendering | rendering hashes are not anchored (A3 §6.4, open question #70) | a decision, not engineering |
| **L6** | the holder had consented to issuance (BR-GC-04(d)) | no ledger event | yes, after counsel (#58, #69) |
| **L7** | the holder was eligible (BR-GC-04(k)) | identity checks are private by law | no |
| **L8** | a reading was judged OK (BR-GC-04(b)) | the quality verdict is the registry's judgement over signed data; the walk proves the data (W3), not the verdict. Under the operator-signed head (§3.1) the operator's own flags are marked per interval and checked against their clearings (W7 (a), W13), so only the registry's computed holds (the ceiling, the night and change checks) remain the registry's word. On the consumption side the marks are counted, not judged: whether a held interval was counted is not checked (S10) | no; the data is proved |
| **L9** | a consumption hour was claimed by one statement only | statements are private (decision-log E159, #48); the Claim Verifier covers it | only by publishing something about claims, a privacy position |
| **L10** | a producer's own emission factor (`ACTUAL_*`) | it is the producer's figure; the grid rung is checked (W14). Under CBAM the figure is the installation operator's to evidence before the declarant's accredited verifier: the operator "shall provide the verifier with the elements of evidence listed in points D.4.3 of Annex II" (Implementing Regulation (EU) 2025/2547, Art. 8(5)), and the factor itself is determined under Annex II D.4.1 or D.4.2 | no; the verifier of the CBAM declaration checks it |
| **L11** | the scheme constants on a certificate and a statement (`energy_carrier`, `conversion_tag`, `configuration_tag`, `scheme_protocol_version`, `claim_scope`, `geographic_granularity`) and the registrant's support declaration (`government_support_scheme`, `government_support_type`) | nothing public states them: each is the registry's statement, or the registrant's, bound by the record's hash only | no; stated |
| **L12** | a retirement was before expiry, to the minute, when its statement anchored after expiry; and a certificate was minted inside its late window when its `ISSUED` anchored after the window (W15) | `cancelled_at` and `issue_date` are the registry's record, each bounded on the ledger only from one side: the retirement by the releasing approval and the statement's Topic C consensus, the mint by its production hour and its `ISSUED`'s consensus; when the anchor falls past the bound nothing on the ledger bounds the gap (§10.2) | by a rule-set cap on how long an `ISSUED` or a statement's anchor may be held, with what becomes of a record past it; W15's and S6b's on-record branches then FAIL beyond the cap (roadmap, *A cap on how long an anchor may be held*); not designed |
| **L13** | the registry's identifiers and labels: the device's name (the registrant's label), the owner's row key (`entity_id`), the scheme's row key (`scheme_id`), the serial numbering, and the legal names a statement prints (the statement's id is S5's: the consumer's attestation names it, A3 §6.1) | none is on a public message: each is bound by its record's hash only. What rests on them is proved: the owner's code and the device by the echo (W1, W6), each cited range by S6b | no; stated |
| **L14** | the consumer's declarations: `beneficiary_name`, `ppa`, the `cancellation_purpose`, and what `meter_quality_attestation_ref` refers to | bound by `statement_hash` (and the reference by the consumer's attestation, S5); their content is not on the ledger | no |
| **L16** | that the party reading the consumption is independent of the consumer, beyond its not being the consumer | A3 §6.1's second limb, the roster's record of who is not independent, is not on the ledger (S10 proves the first) | no; stated |
| **L17** | that a grid certificate's factor was the one the registry held when it minted, when a successor anchored before its `ISSUED` | the registry mints under the factor whose confirmation it has recorded, which trails consensus; the ledger shows the successor's anchor and the `ISSUED`, not when the registry recorded the one (§10) | yes: a rule-set bound on the gap and issuance holding while Topic D's view is staler (roadmap, *A bound on a grid factor's staleness*) |
| **L18** | that the holder authorised a transfer or a retirement | `TRANSFERRED` and `CANCELLED` carry the platform key's signature only: the walk proves the registry recorded the act, and ownership by replay (S6, S6b), not who asked for it. The holder signatures that exist are made by the registry with keys it holds. The sender's `ENCUMBRANCE_CREATED`, a recipient's decline (`ENCUMBRANCE_RELEASED`) and the consumer's attestation are signed with the account's registered key, sealed in Carboni's custody (A6 §1.1). They show the registry's records agree with each other, as an operator's signature does under `CARBONI` custody (L2). The recipient's acceptance carries no holder signature at all | yes, by a later unit: a holder's own key signing its act on Topic B. A new member is additive (§2), and its requirement would be a dated rule-set rule. The room is measured: at the worst case, with a holder signature member added, `TRANSFERRED` has 304 B to spare, `CANCELLED` 219 B by a statement and 170 B by a colouring (`TestTheLifecycleEnvelopesWorstCaseIsOneChunk`, `internal/lifecycle`). Until then the authorisation is the registry's word: the registry authorises a holder's act by the holder's authenticated session, as an account-based registry does. The EnergyTag Scheme Standard V2 asks for none: the word "signature" does not occur in its held text |

**Retired limit numbers, never reused:** L5, BR-GC-04(e)'s exclusivity, which is walk step W17 (decision-log E334); L15, which hour of a multi-hour Topic A batch produced the energy, which the operator-signed head's hourly leaves now prove (W3, W7 (a), W13, S10; decision-log E329).

### 10.2 Ownership — who held a cited range when it was retired

The rule (form (C)). For each cited range of a batch, the walk reads every Topic B event of the batch from its `ISSUED`
up to and including this range's `CANCELLED` (stretch P8). That stretch is **finished**: of two conflicting events the
later is the invalid one, so no event later on Topic B can invalidate this `CANCELLED`.
- **Holders.** `TRANSFERRED` is replayed in Topic B order from the `ISSUED`'s holder. A transfer is valid only if its
  sender holds every serial it names and none of them is cancelled. A void (`REVOKED`, `EXPIRED`, `WITHDRAWN`) never
  invalidates a transfer by its position: an honest transfer can land after a void, because the void releases every live
  hold while a confirmed transfer's escrow stays active until its `TRANSFERRED` anchors. What a void removes is judged at
  the cancellation.
- **A cancellation** is valid only if its holder — the statement's `consumer_account_id`, or a colouring's storage
  device's owner — holds every serial it names, none cancelled before it, and its record's `cancelled_at` lies between
  the releasing approval's consensus and the statement's Topic C consensus (a colouring's: its `SCR_COLOURED`), and
  before `expires_at` (§3.2's one expiry rule: the record instant, never message order). Before expiry is **proven** when
  that Topic C consensus is itself before `expires_at`, and otherwise rests on the registry's record (`VALID_ON_RECORD`,
  L12).
- **Overlap.** Of a `CANCELLED` and a `WITHDRAWN` naming one serial — the `WITHDRAWN`'s ranges are its `effects_root`
  leaves, carried and re-hashed — the later on Topic B is invalid.
- **The batch total.** `REVOKED` and `EXPIRED` state only a size, so they are judged on the total: in Topic B order, the
  event at which cancelled Wh plus voided Wh first exceeds `volume_wh` is invalid and is not counted. A `WITHDRAWN` counts
  its leaves' size. An honest registry never trips it: `revoked_wh` and the expired size are the live remainder after
  every cancellation and withdrawal the database holds, published or not.
- **Range.** An event naming a serial outside `[serial_start, serial_end]` is invalid.

**What the walk reads.** The batch's serial range and holder are its `ISSUED`'s (`serial_start`, `serial_end`,
`entity_id`), and its `expires_at` is the pre-image that `ISSUED` anchors. A cited range's `cancelled_at` is its
`cancellations` `sv=1` pre-image — the one whose hash is the `CANCELLED`'s `record_hash`, which must state the event's
range — and its upper bound is the Topic C consensus of the statement the `CANCELLED`'s `topic_c_seq` names. The holder's
data carries both pre-images: a statement PDF's verification record (A4 §4.1a), or an evidence bundle's `cancellations`
and `gc_batches` nodes. An item it does not carry makes S6b `INCOMPLETE`, named. The releasing approval needs nothing
carried: it is the one Topic R's chain assigns the batch — its home when the `ISSUED` confirmed by the home's cutoff,
else the approval whose late window holds the `ISSUED`'s consensus (§3.6) — and whether the batch is a leaf of its root is
W8's. A `CANCELLED` of another statement, or of a colouring, is not judged: its record is not this holder's to carry.
It still takes the serials it names, so a later event naming one of them is the later of two conflicting events. A
`WITHDRAWN` names a meter, not a batch: it counts only where its `METER_CORRECTION`'s period holds the batch's hour, and
then by its leaf for the batch, which W9 proves; without that leaf the range is `INCOMPLETE`.

A `CANCELLED` judged invalid FAILs S6b, naming the event that made it so. The vectors below are computed by the reference
rule (`tests/design/ownership.py`) and recomputed by the harness: each is a batch of serials 1–100 held by `EG-0001`, its
events in Topic B order and the verdict on each. A verifier runs the same block as its table test.

```json
{"batch": {"serial_start": 1, "serial_end": 100, "holder": "EG-0001", "released_at": "2026-08-01T09:00:00Z", "expires_at": "2027-07-01T00:00:00Z"},
 "vectors": [
  {"name": "pair-TT-chain", "row": 1, "events": [{"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}, {"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0002", "to": "EG-0003"}], "verdicts": ["VALID", "VALID"]},
  {"name": "pair-TT-notheld", "row": 1, "events": [{"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}, {"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0003"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-TC-recipient", "row": 2, "events": [{"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0002", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "VALID"]},
  {"name": "pair-TC-sender", "row": 2, "events": [{"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CT-after", "row": 3, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CC-double", "row": 4, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "CANCELLED", "serial_start": 20, "serial_end": 60, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CE-proven", "row": 5, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "EXPIRED", "wh": 50}], "verdicts": ["VALID", "VALID"]},
  {"name": "pair-CE-before", "row": 5, "events": [{"event": "EXPIRED", "wh": 50}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2027-06-30T23:00:00Z", "anchored_at": "2027-07-01T00:10:00Z"}], "verdicts": ["VALID", "VALID_ON_RECORD"]},
  {"name": "pair-CE-after", "row": 5, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2027-07-01T01:00:00Z", "anchored_at": "2027-07-01T01:05:00Z"}, {"event": "EXPIRED", "wh": 100}], "verdicts": ["INVALID", "VALID"]},
  {"name": "pair-C-before-release", "row": 5, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-08-01T08:00:00Z", "anchored_at": "2026-08-01T10:00:00Z"}], "verdicts": ["INVALID"]},
  {"name": "pair-C-after-anchor", "row": 5, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-02T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["INVALID"]},
  {"name": "pair-CR-late-landing", "row": 6, "events": [{"event": "REVOKED", "wh": 50}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-02T10:00:00Z"}], "verdicts": ["VALID", "VALID"]},
  {"name": "pair-CR-overdraw", "row": 6, "events": [{"event": "REVOKED", "wh": 60}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CE-total", "row": 7, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "EXPIRED", "wh": 60}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CW-leaves", "row": 8, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "WITHDRAWN", "leaves": [[40, 60]]}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-WC-leaves", "row": 8, "events": [{"event": "WITHDRAWN", "leaves": [[40, 60]]}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-CW-total", "row": 8, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "WITHDRAWN", "wh": 60}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-ET-honest", "row": 9, "events": [{"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0001", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}, {"event": "EXPIRED", "wh": 50}, {"event": "TRANSFERRED", "serial_start": 51, "serial_end": 100, "from": "EG-0001", "to": "EG-0002"}, {"event": "CANCELLED", "serial_start": 51, "serial_end": 100, "holder": "EG-0002", "cancelled_at": "2027-07-02T10:00:00Z", "anchored_at": "2027-07-02T10:05:00Z"}], "verdicts": ["VALID", "VALID", "VALID", "INVALID"]},
  {"name": "pair-RT-after", "row": 9, "events": [{"event": "REVOKED", "wh": 100}, {"event": "TRANSFERRED", "serial_start": 1, "serial_end": 100, "from": "EG-0001", "to": "EG-0002"}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 100, "holder": "EG-0002", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "VALID", "INVALID"]},
  {"name": "pair-WT-leaves", "row": 9, "events": [{"event": "WITHDRAWN", "leaves": [[1, 10]]}, {"event": "TRANSFERRED", "serial_start": 1, "serial_end": 50, "from": "EG-0001", "to": "EG-0002"}, {"event": "CANCELLED", "serial_start": 1, "serial_end": 50, "holder": "EG-0002", "cancelled_at": "2026-09-01T10:00:00Z", "anchored_at": "2026-09-01T10:05:00Z"}], "verdicts": ["VALID", "VALID", "INVALID"]},
  {"name": "pair-RE-total", "row": 10, "events": [{"event": "REVOKED", "wh": 60}, {"event": "EXPIRED", "wh": 50}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-WR-total", "row": 10, "events": [{"event": "WITHDRAWN", "leaves": [[1, 30]]}, {"event": "REVOKED", "wh": 80}], "verdicts": ["VALID", "INVALID"]},
  {"name": "pair-outside-range", "row": 11, "events": [{"event": "TRANSFERRED", "serial_start": 90, "serial_end": 120, "from": "EG-0001", "to": "EG-0002"}], "verdicts": ["INVALID"]}
 ]}
```

## The signature every anchored message carries

**What `actor_sig` signs — one construction, stated once.** On Topics A, B, C, D and DID, `actor_sig = Ed25519(SHA-256(JCS({sv, topic, payload})))`: the signed document is the JSON object whose three members are the envelope's `sv` (an integer), its `topic` (a string) and its `payload` object **entire**, under the member names `"sv"`, `"topic"` and `"payload"`, canonicalized under this section's discipline (JCS / RFC 8785, the canonical instant form and type pins below, Unicode NFC), and the message passed to Ed25519 is the digest's **32 raw bytes** — never the `sha256:<hex>` rendering, for the same reason a Merkle node's operands are raw bytes (below): a printed digest is a rendering of a value, and a signature takes the value. **That raw-bytes rule is general, stated here once rather than at each site:** wherever this design writes an Ed25519 over a hash — `Ed25519(statement_hash)` (A3 §6.1), the approval payload's `Ed25519(SHA-256(JCS_bytes))` (§3.6), `Ed25519(bundle_hash)` (§11.3) — the message is the digest's 32 raw bytes. The one hash-signing outside this rule is §3.4's `authorizers[].sig` on a Carboni-side revocation: A6 §1.5 owns the ceremony that produces it, and it is a WebAuthn assertion whose challenge is `case_file_hash` (§8; roadmap, *The Carboni-side revocation waits on open question #9 (e)*). A FIDO2 authenticator signs its own assertion, never caller-chosen bytes, so this rule cannot describe it. The other envelope members (`nonce`, `ts`, `actor`, `record_hash`) are **not** in the signed document, and neither — necessarily — is `actor_sig` itself: a signature over a document cannot be a field of that document (§3.6). The instance pair is excluded deliberately, not by omission. **`record_hash` is outside it** because on these four topics the registry makes it as it makes the signature, so signing it binds nothing against the one party able to change it; and on Topic R the record it hashes contains EgyptERA's own signature, so signing it would be circular. **`actor` is outside it** because a key verifies for one account only, and both ends hold that true: the registry refuses a key a second account already holds (A1 `uq_acct_key_public_key`), and §10.1's walk fails every line that credits a party other than the registry under a key another account's registration on Topic D also carries. **On these four topics the signed form takes nothing from the registry**, which signs and publishes both: its value is one construction on every topic the registry signs, and a guard against a holder of a topic's submit key who does not hold the issuer key. **No other document signed by the same keys has exactly the members `payload`, `sv` and `topic`**, so an envelope's `actor_sig` is never another document's signature; the harness holds every vectored signed document to that. Worked: A2 §3.4's ANOMALY_RESOLVED example at Topic D sv 4 signs the 178 bytes `{"payload":{"event_type":"ANOMALY_RESOLVED","reading_id":"EG-0001-F01-M01@2026-07-01T10:15Z/EXP","reason":"CT ratio wired wrong on site","verdict":"REJECTED"},"sv":4,"topic":"D"}`, whose digest is `signed_document_digest = sha256:e502030d034fc2c30cec5575d0cb2f21a96167d68ac6e85bf764544cca5fba84`. *Rejected — signing the payload alone, `Ed25519(SHA-256(JCS(payload)))`:* `sv` and `topic` are the bytes a reader parses the payload by, and a member no signature covers is the publisher's to change (§10.3). With one readable version a changed `sv` only makes a message unreadable, which fails the step that reads it; once two versions are readable — as they are again from the first deployment whose records are kept — a writer could present a signed payload under the version that states less, and change what a verifier concludes from it without breaking the signature. Both members are constants known when the document is signed, so binding them adds no wire byte. *Rejected — carrying `sv` inside the payload instead:* a second copy that can disagree with the envelope's, and seven bytes on an `ISSUED` sized against the 1,024-byte bound. *Rejected — pure Ed25519 over the raw JCS bytes:* every signature this design defines over its own canonical JSON signs a digest, so a raw-bytes `actor_sig` would put two constructions on one field and buy nothing a digest does not deliver — the payload is on-chain, so a verifier holds its exact bytes either way. *Rejected — including `nonce` and `ts` in the signed document:* the actor signs at **act** time and the envelope is minted at **enqueue** (§4.2), so the nonce and the timestamp do not exist when the first signature is made, where `sv` and `topic` are constants of the topic known at the act — EgyptERA is the structural case: it signs the canonical approval payload at the freeze, when there is no outbox row and no Topic R traffic at all (§3.6 step 0) — and `ts` is the application clock no verification resolves against (above), so signing it would attest a value every verifier must ignore. Nor does the exclusion loosen instance identity: the nonce is deterministic over the event's domain key (§2) — for lifecycle events that key is itself an echoed payload member (`gc_id`, `transfer_id`, `cancellation_id`, `correction_id`, …), so the signed bytes fix the nonce's pre-image and a same-payload replay collides on `uq_outbox_nonce`; a governance event keyed on its row PK collides the same way, because a replay replays the stored envelope, nonce and all (§4.2); what remains — a topic-submit-key holder replaying a signed payload under a foreign nonce, outside the outbox — is surfaced by §4.4's chain→DB sweep as a message with no `PUBLISHED` outbox row: detected, not cryptographically refused, and reachable only with the topic's submit key — for Topics B, C and D the 2-of-2 service key (A6 §1.2). On Topic A the construction is the same and the signer is the operator: the payload is the head the operator signs, entire (§3.1, decision-log E329), so every member a reader credits to the operator is under the operator's signature. Topic R's envelope `actor_sig` is EgyptERA's `era_signature` itself — `Ed25519(SHA-256(JCS(payload)))` over the canonical act payload, §3.6's construction, the bytes EgyptERA signs at the freeze; it is produced by the ERA-custodied shard, never the Carboni-held one (A6 §1.3), through §3.6's handshake. The signing key resolves at the message's **consensus timestamp**: the actor's registered key (`account_key_registrations`, §3.4), or for the platform actor the issuer key the DID `assertionMethod` names (§3.5) — the resolution §10 performs, Step 2 for the platform actor and Step 3 for the operator. The construction is part of each topic's schema semantics: **changing it is a semantic change and bumps that topic's `sv`** (above).

## The canonical forms the hashed bytes use

**Every integer the canonical bytes carry is inside ±(2^53 − 1)** — I-JSON's interoperable range (RFC 7493 §2.2), the range in which every integer has exactly one IEEE-754 double. Inside it an integer's digits and RFC 8785's ECMAScript double form are the same bytes, so every canonical byte string this design produces — anchored pre-image, envelope payload, signed document, or a hash the registry keeps for itself (an admin approval's payload, an audit entry's detail) — is stock RFC 8785, which any third-party JCS implementation reproduces. Outside it the two forms part (RFC 8785 rounds 2^53 + 1 to 2^53), so canonicalization **refuses** such an integer, in whatever spelling it arrives (`9007199254740992.0` and `1e21` name integers too), rather than emitting it verbatim or rounding it; a value that large is carried as a string, as a decimal already is. The range is part of every enveloped integer's class rule below: it is the outer bound on each, and a member bounded by nothing tighter is priced at it. *Rejected — emit every integer exactly and record the deviation*: the bytes would then be Carboni's variant of JCS, which every third-party verifier must implement to reproduce a hash, and third-party reproducibility is the reason the design canonicalizes with JCS at all (ADR-009). *Rejected — round through the double, as a stock implementation does*: it hash-binds a value other than the one written, silently.

**The canonical instant form — `YYYY-MM-DDTHH:MM:SSZ`, and this is a canonicalization rule, not a display preference.** Exactly second precision, **no fractional-seconds part at all** (not even `.000`), UTC only, literal trailing `Z` — never `+00:00`, never a lower-case `z`. JCS canonicalizes JSON *structure*; it does not touch the inside of a string, so `2026-07-01T10:00:00Z`, `2026-07-01T10:00:00.000Z` and `2026-07-01T10:00:00.000000Z` are the **same instant and three different pre-images with three different `record_hash`es**. That is not a theoretical hazard: Postgres holds `TIMESTAMPTZ` at microsecond precision and Go's `time.Time` at nanosecond, so a row serialized from memory and the same row serialized after a database round-trip will disagree unless the form is pinned. Serializers **truncate toward negative infinity** to the second (never round, which could move an instant across an hour boundary and change the `production_hour` a certificate claims); anything the design needs at sub-second resolution is carried as an explicit integer field, never as digits smuggled into a timestamp. **The stored instant is the canonical instant, so where the truncation happens decides whether it is allowed.** Where the registry makes the bytes a party signs, it truncates the instant *before* it stores and renders it, and the row and the signed bytes agree. Where a third party signed the bytes, an instant with a fractional part is **refused, never truncated**: truncating would store an instant the signer never wrote while its signature still verified over the truncated form, and two bodies differing only in the fraction would resolve to one retry identity. The meter door is that case (A4 §5.3, `INTERVAL_INVALID`). Every timestamp-typed field in every projection, every payload and every canonical statement obeys this — it is what makes A2 §10's "reproducible by any third party" true rather than aspirational. **It does not reach inside identifiers that happen to embed a time**: `reading_id` (`EG-0001-F01-M01@2026-07-01T10:00Z/EXP`) and `gc_id`'s `20260701T10` segment are opaque strings matched verbatim against the rows that already carry them, so "normalizing" them to second precision would break the join keys rather than canonicalize anything. For `gc_batches` the projection is the **immutable issuance-snapshot fields only** — it **excludes** the row's mutable lifecycle and overlay state, its anchor pointers and its DB-assigned columns, which are bound instead by the later events that change them (each with its own `record_hash`). **The enumeration is ADR-009's and is deliberately not repeated here**: a partial second copy is worse than none, because a reader who counts the members of this one and finds it shorter cannot tell an exclusion from an omission. Ownership is not excluded but **absent**: it is a serial-range fact held in `gc_holdings`, so there is no owner column on the batch for a projection to take a view on. The exact pre-image bytes are **archived to WORM** at anchor time (alongside the `hcs_outbox` envelope, A6 §5); verification re-hashes that archived pre-image. Adding a column bumps `sv` for new rows; every historical projection is retained, so old records verify forever. Every anchored table carries `sv` for this purpose. **ADR-009 owns that list** — which tables carry `sv`, and each one's explicit per-`sv` allow-list — and this file deliberately keeps no second copy: an implementer must open ADR-009 for the field lists in any case, so a table roster here would buy nothing and could only drift out of step with the one that governs. What matters at the envelope layer is the **converse**, because it is the half that bites: a table with **no** projection carries no `sv` and anchors no `record_hash` of its own. `correction_hour_effects` is the case that proves it — the whole set of effect rows is bound by the parent correction's `effects_root` (below), so there is nothing for a per-row projection to version.

## The issuer key at a given instant

**Time-based (`versionTime`) resolution — not current-only.** A GC / statement signature made at time *t* MUST verify against the DID document that was valid **at *t***, not the current one; otherwise every certificate signed before a key rotation would fail to verify. Each DID-topic version carries a validity interval (`did_documents.valid_from/valid_until`, A1); rotation closes the prior interval and opens the next, so the intervals partition time with no gap or overlap. Verification resolves the version whose interval contains the artifact's **HCS consensus timestamp** (the DID Core `versionTime` parameter) — **strictly the consensus timestamp of the signed message, never the payload `ts` (application clock)**. Using `ts` would be unsound: a compromised-then-rotated-out key could backdate `ts` to before its rotation to make a forged signature resolve against the revoked key. The genesis document is version 1; the current document is the one with `valid_until IS NULL`. §10's procedure reads every version on the DID topic and resolves each artefact against the version whose act-stamped interval (below) contains its consensus timestamp — it does not collapse to the latest document.

**The interval's start is the instant the version takes effect, and it is one rule for every key-bearing interval in this design** (`did_documents.valid_from`, `account_key_registrations.key_valid_from`): stamped by the **act** that writes the row — the bootstrap for a genesis, the ceremony for a rotation, the registration for a key — taken to the whole second its anchor renders (§2) — the act's own second for a genesis or a registration, and for an account-key rotation the next whole second after its release, which the release waits for before it commits (§3.4) — and bound in that row's pre-image (ADR-009); the version's own consensus timestamp is at or after it; every artefact is resolved by **its** consensus timestamp against those intervals; and **no artefact signed under a version is submitted before that version's message has confirmed**, so the interval Carboni stores and the interval a mirror-only verifier reconstructs from the DID topic differ only on a window that contains no artefact. Two consequences are enforced rather than assumed: the issuer refuses to mint while no current `did_documents` version has its `version_seq` (an error, not a skip — the `rules_engine_build` posture), and the Topic B, C and D consumers — every topic whose messages the platform actor signs with the issuer key (A6 §1) — refuse to claim while it does not. **The key the platform signs with is held to that version as well**, because an anchor is permanent and an `actor_sig` made by a key no version names verifies under none, ever: the worker refuses to start, the issuer refuses to mint (`ISSUER_KEY_UNBOUND` — the ISSUED envelope's own `actor_sig` is verified under the key of the anchored version in force before anything is written) and the Topic B, C and D consumers refuse to claim, each while `CARBONI_ISSUER_KEY` is not the assertion key of the anchored version in force. **The server, which signs the registry's Topic D acts in their own transactions (§3.4), refuses to start on the same mismatch, held against the current version — the anchored one in force, or, before the genesis has confirmed, the pending genesis the bootstrap wrote — so a key the genesis does not name is refused at start rather than discovered by the first row it signs being held for ever; and every platform-signed row is checked once more at the consumer**: a Topic B, C or D row whose platform `actor_sig` does not verify under the key the anchored version names is held, recorded and alerted, never published — so a row signed before the genesis confirmed, by a key the genesis did not name, cannot anchor. **The same ordering rule holds for account keys, and it is one rule for every topic an account's key signs on:** a Topic A batch, whose `actor_sig` is its operator's `operator_sig` (§3.1); a Topic D row an account signed; and a Topic C statement whose `consumption_evidence.consumer_attestation_sig` is non-null — each is held at its consumer until the anchor of the signing account's key interval in force when the row was enqueued — its `ACCOUNT_REGISTERED`, or after a rotation its `ACCOUNT_KEY_ROTATED` — has confirmed, so no envelope reaches consensus before the key it verifies under (decision-log E171, E303). *Rejected — exempt Topic A, because an operator is registered long before its first batch:* that is a fact about the usual order, not a rule that holds it, and the same argument would exempt Topics C and D; a batch anchored before its signer's key is a reading no mirror-only verifier can attribute, and delaying an anchor while the key's own anchor lands is the conservative failure. The key is resolved by the same `versionTime` resolution §10 step 2 runs, over the registry's anchored `did_documents` rows — which `trg_did_frozen` holds to the bytes their anchors committed to — rather than the archive, which is the offline verifier's independent source. A **rotation** drains the outbox of every row signed under the predecessor before it stamps the successor's `valid_from`, so a legitimately signed, late-published old-key message never resolves to the new key; a rotation forced by compromise cannot drain — the pending rows may be forged — and needs a compromise-rotation ceremony, which A6 §1.1 (iii) names, A6 §1.5's break-glass roster performs, and the roadmap holds until it is specified.

## The Merkle construction behind every root, with its vectors

**Merkle construction (one rule, used by every root in this table).** RFC 6962 domain separation, over the member IDs sorted **ascending as UTF-8 NFC strings**: `leaf = SHA-256(0x00 ‖ id)`, `node = SHA-256(0x01 ‖ left ‖ right)`; an odd node is **promoted**, never duplicated (duplication enables the CVE-2012-2459 forgery). The empty set's root is `SHA-256("")`. This yields a deterministic root any third party recomputes from the enumerated set — and per-member **inclusion proofs** against it. The `"sv":2,` prefix costs 7 B — negligible.

Three things about that one line decide the bytes, and each of them was two answers while it was only prose. **These are frozen: a root is regulator-signed (`released_root`) and serves inclusion proofs forever, so a reading changed later invalidates every proof already issued. Do not restate them as a preference.**

- **`‖` is BYTE concatenation, and a node's operands are the 32 RAW digest bytes of `left` and `right` — never their hex renderings.** Every digest printed in this document, and every `sha256:<hex>` column in the schema, is a *rendering* of a value, not the value; `node` takes the value. Hex concatenation is perfectly self-consistent and gives a different root: over the worked set below it yields `8946f2879704380e5e38196f7364bc2e1e916bc1eec942a4ec6de1771a4d2d62` instead of `9d2f78…`. *Rejected — concatenate the 64-byte UTF-8 hex strings*, for the same reason ADR-009 rejects it for `prev_hash_bytes`: it makes the root depend on a display convention that a column's storage format could change. ADR-009 states the rule for the audit chain's one chained operand; **this bullet states it for every Merkle node in the design**, and the two are the same rule.
- **Where a member is itself a hash, it is the full stored `sha256:<hex>` string with LOWER-CASE hex**, taken as UTF-8 NFC bytes — `digest_hash` is the case that has this shape (its members are `audit_log.record_hash` values, A1). The `sha256:` prefix is part of the member and the case is part of the pre-image: an upper-case rendering of the same digests is a different member set and a different root. ADR-009's type pins carry this as the rendering rule for every hash-valued column.
- **A ONE-member set's root is the leaf itself** — `root = leaf[0] = SHA-256(0x00 ‖ member[0])`, RFC 6962's `MTH({d(0)})`, with **no node computed at all**. Promotion applies at every level including the first, so a lone leaf is carried up unchanged. *Rejected — `root = SHA-256(0x01 ‖ leaf ‖ leaf)`.* That is precisely the duplication this construction refuses one sentence earlier and the shape the CVE-2012-2459 forgery rests on, and it gives a different root for the same single row. The singleton is not an edge case here but the **common** one: `input_batch_count ≥ 1` is explicitly admitted (§3.2.1), and a one-hour correction, a one-SCR discharge, a one-batch approval period and a one-entry audit day all reach it. It is worked to bytes below, beside the odd-set vector.

**Golden vector for the construction — worked to the root, because prose alone has never been enough here.** Every other published hash rule in this tree carries a vector recomputed by the harness; this one is used by every anchored count-plus-root §2 tabulates and had none, so two implementers could differ on the odd node, on the leaf prefix, or on how an absent field renders and both believe they were conformant. The set below is three `correction_hour_effects` rows of one correction (`effects_root`, ADR-009), deliberately **odd** so promotion is exercised, and its middle row has **no withdrawn range**, so the absent-field rendering is pinned in bytes rather than described:

```
2026-07-01T10:00:00Z|11111111-1111-4111-8111-111111111111|9000|8000|1000|0|7501-8500|7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c
2026-07-01T11:00:00Z|22222222-2222-4222-8222-222222222222|9000|8600|0|400|null|a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
2026-07-01T12:00:00Z|33333333-3333-4333-8333-333333333333|9000|8700|300|0|8701-9000|3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e
```

```
leaf[0] = SHA-256(0x00 ‖ member[0]) = f52f86072e7430c5d46a4f3e459a9cd197f8c5093edcb3724d6e08e16bb8eb89
leaf[1] = SHA-256(0x00 ‖ member[1]) = 0b542d813d4640390056118bf6ab7dadeabe7c64c5daf478e57957350510b567
leaf[2] = SHA-256(0x00 ‖ member[2]) = 057030c5193996a41f40347eca774c9189d6de945d6effb0c0677784a1b02b69
node    = SHA-256(0x01 ‖ leaf[0] ‖ leaf[1]) = 59221705eaa7ff04d2b3d55533e640b019fe1c987b9fd06df3cc7436b85f9e25
merkle_root = SHA-256(0x01 ‖ node ‖ leaf[2]) = 281ea88978a28381d4ac327105fa9b944d6dd17ff4bf8a1ed61ae317d62cb202
```

`leaf[2]` is **promoted** to the second level unchanged — it is not paired with a copy of itself, and duplicating it yields a different root by construction (CVE-2012-2459). The members are already in ascending order, and the sort is over the **member strings**, never over the leaf digests. Every `‖` above is a concatenation of **raw bytes**: `0x00`/`0x01` are single bytes, a member is its UTF-8 bytes, and `leaf[i]`/`node` are the 32 bytes the previous line produced — not the 64 hex characters it is printed as. The **empty set's root is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`** (`SHA-256("")`), which is the one root carrying no domain-separation prefix.

**And the singleton, worked to a root for the same reason** — it is the case the rule above had to state, it is the common one, and a vector that only ever exercises a three-member set leaves it entirely unpinned. One `correction_hour_effects` row, the same leaf format:

```
2026-07-01T10:00:00Z|11111111-1111-4111-8111-111111111111|9000|8000|1000|0|7501-8500|7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c
```

```
leaf[0]     = SHA-256(0x00 ‖ member[0]) = f52f86072e7430c5d46a4f3e459a9cd197f8c5093edcb3724d6e08e16bb8eb89
merkle_root = leaf[0], promoted with no node computed = f52f86072e7430c5d46a4f3e459a9cd197f8c5093edcb3724d6e08e16bb8eb89
```

## A statement's hash

Serialization rules — **the same ADR-009 discipline as `record_hash`** (not a weaker home-grown rule): **JCS / RFC 8785** canonicalization, type-pinned — **`match_pct` and every decimal is a fixed-scale string** (e.g. `"97.79"`, 2 dp), never a JSON float (a bare float has no canonical cross-language byte form → a Go and a Java/JS verifier could hash differently); timestamps fixed-form RFC-3339 UTC; Unicode NFC; **every array in a defined order — all three of them**, because JCS sorts an object's keys and leaves arrays exactly as the serializer emitted them: `cancelled_serials` by `batch` then `start ASC`; `per_hour_match` by `hour ASC`; and `consumption_evidence.reading_batch_refs` **ascending as UTF-8 NFC strings**. An array left unordered is not a smaller gap than an unordered key set — it is the same gap, and the third one had no rule while the other two did. *Rejected — order `reading_batch_refs` by the numeric Topic-A sequence it embeds*: nothing in this design pins the internal shape of a batch ref, so a numeric rule would require parsing a string that is deliberately opaque, and it stops being defined the moment a ref names anything other than a `topicA:seq:` pointer. Sorting the strings needs no knowledge of what they mean and is the same rule A2 §2 uses for every Merkle member set. These rules govern **this document** — the bytes that are hashed, signed, anchored and archived. The API's response DTOs (A4 §4.2, §4.5 — the preview, the execute, the re-report and the owner's statement list alike) are a separate, never-hashed representation and carry the same values as ordinary JSON numbers. `statement_hash = SHA-256(JCS_bytes)`; `issuer_sig = Ed25519(statement_hash)` with the platform issuer key — the Ed25519 message is the digest's 32 raw bytes, never its `sha256:<hex>` rendering (A2 §2). The **exact canonical bytes are archived to WORM** (A6 §5), under their own hash — the key is `statement_hash` — by the act that signs them, before the issuer key is called (§3.5), because no row holds them to re-render from: the per-hour consumption they carry is frozen on the spent preview token alone. The Topic C step re-reads them from the archive and re-hashes them before it publishes, and never anchors a statement whose bytes the archive does not return under its hash (decision-log E179). So the PDF's attachment and the evidence bundle carry the archived bytes as they are, and the owner read carries them plus the three members this section excludes (`statement_hash`, `issuer_sig`, `hcs_anchor`); none is ever re-serialized from columns. Verification is reproducible by anyone holding these bytes from the anchored hash (§6.3).

The published statement vector's hash:

```
statement_hash = sha256:c221627ace31a20152a76953ddd557b7d89ecef99f4d1d47daeb1fd62fabc595
```

## What later acts did to a statement's certificates

- `flag` ∈ `REVOKED` (whole batch; the reason is the `REVOKED` event's) · `WITHDRAWN` (the cited serial range intersects a withdrawn range on one of the batch's `correction_hour_effects` rows; the event is the correction's `WITHDRAWN`) · `CARRIED_DEBT` (the cited batch has a `correction_hour_effects` row with `carried_debt_wh > 0` — a later correction found part of the batch unsupported after those serials were used, so the shortfall is repaid from the device's later production rather than voided; the event is the correction's Topic D `METER_CORRECTION`, and the flag also carries `remedy`) · `NETTED` (the cited batch repaid part of an earlier correction's debt when it was minted; the event is its Topic D `CORRECTION_SETTLED`). Each flag names the anchored event that caused it, so the disclosure is itself verifiable, and names it by pointer only — the one pointer shape every verdict carries, `{topic, topic_id, seq, network}` (A4 §4.5), with `seq` null while the event has not anchored.
- **`CARRIED_DEBT` is set on every cited range of the batch, once the correction's `METER_CORRECTION` has confirmed** (decision-log E243). The debt is the batch's, not a range's: its used serials are commingled, so nothing identifies whose retirement the unsupported Wh were, and over-disclosure is the fail-safe direction — concealment is the one failure refused. A correction not yet anchored is a draft (A1) and is not disclosed. The flag carries **`remedy` ∈ `OPEN | SETTLED | WRITTEN_OFF`**, read live from `meter_corrections.status` and disclosed from the anchor of the act that set it: `OPEN` while the shortfall is being repaid, `SETTLED` once its netting has repaid it and every `CORRECTION_SETTLED` of the correction has confirmed, `WRITTEN_OFF` once the four-eyes write-off has given it up and its `CORRECTION_WRITTEN_OFF` has confirmed (A2 §3.4). Until that anchor the act's row is still the draft its freeze trigger lets be deleted (A1), so the remedy reads `OPEN` — the state the chain carries — for the reason a correction not yet anchored is not disclosed. One flag per correction carrying debt on the batch. No Wh figure for the batch and no correction id appears on the public route: the pointer leads to them, as on every flag.
- **`NETTED` is a disclosure, not an effect: it does not count in `citations.affected` or `affected_wh`.** Netting happens at issuance, so a netted batch was minted smaller *before* any statement could cite it and certifies exactly its volume (ADR-015); counting it would tell a fully backed buyer that part of its backing was voided. It stays a flag because the later buyer is owed the disclosure that its certificate's hour repaid an earlier meter fault (A1 `meter_corrections`). `REVOKED`, `WITHDRAWN` and `CARRIED_DEBT` count; a range's affected Wh is the largest of its counting flags' (the whole range for `REVOKED` and `CARRIED_DEBT`, the intersection for `WITHDRAWN`).
- **One walk, three surfaces.** The public statement verify, the owner's statement list (`GET /v1/statements`, its `correction_status` block, A4 §4.5) and the holder's GC bundle (`carboni_ext.correction_flags`, per holding range, A4 §4.1) read the same walk and the same flag rules. The PDF never shows live status (§6.4: it renders from the archived canonical bytes, and already prints where the public check lives); no statement document, `statement_hash`, Topic B or C payload or golden vector changes, because the flags are live verdicts on reads.
- `verified` **never flips** because of a later flag — the statement is authentic and, per BR-GC-12, remains valid; `citations.affected` is the separate disclosure that part of its backing was afterwards voided or found unsupported. Reporting them as one value would either falsely invalidate a valid statement or silently conceal the revocation.
- **`consumer_attestation_valid` is `null` on a compensating statement, and `verified` is computed without it.** A
  document whose `compensates` is non-null carries no consumer attestation (§6.1: the remedy is issued on the registry's

## The evidence bundle's signature and its vector

### 11.4 The signing key

**`bundle_sig` is produced by the platform issuer key — the key that signs the statement inside the bundle —
and verification resolves it at the statement's Topic-C consensus timestamp**, by `versionTime` DID
resolution (§3.5), exactly as the statement's own `issuer_sig` is resolved. One signer, one resolution
instant, one idiom: the assembler (§11.1) signs only with the key in force at that consensus instant, and signs
nothing when the key it holds is not that one, so a verifier who can check the statement's signature can check the
bundle's with nothing new. The bundle carries no signing clock of its own — an
application-clock `signed_at` is exactly the resolution basis A3 §6.1 rejects for the statement, and the
bundle has no consensus instant of its own precisely because it anchors nothing.

**A4 §1's rule — *"do not add signature steps whose only signer is a Carboni-held key"* — is answered, not
waived.** That rule bars ceremony *inside* the trust boundary, where a Carboni signature is not evidence
against Carboni and every element already carries its anchor. The bundle's signature is addressed to a
different threat: the file travels through the exporter's and the declarant's hands, and what the signature
defends is the **assembly** — the set composition, the check triples and the `regulatory_standing` text,
none of which is anchored anywhere — against tampering after the file leaves the registry. That is
precisely the job `issuer_sig` already does for the statement, done here by the same key for the same
reader. The honest limit is ADR-011's and is stated, not hidden: `bundle_sig` attributes the assembly to
the registry and is no evidence against the registry; the strong verification path remains per-element,
against the anchors.

*Rejected — serving the bundle unsigned*, on the argument that every element already verifies: per-element
verification proves each element genuine, not that the set is the right set. An intermediary could swap the
accreditation act for a different genuine anchored act, edit a check triple, or delete the
`regulatory_standing` disclaimer — the overstatement failure the *What it is not* paragraph calls worse
than no artefact — and no hash inside the file would object. *Rejected — a dedicated bundle-signing key*: a
second custody surface, a second DID registration and rotation story, and a second resolution path every
verifier must implement, for no independent trust gain — it would live in the same KMS custody as the
issuer key (A6 §1.1), so it narrows nothing while doubling the machinery.

The published bundle vector's hash:

```
bundle_hash = sha256:e30e5d109cf13868645c77d6f63ef52541da441f3de796a5fe9726ecf96abe3c
```
