// Package bundlefmt is the CBAM evidence bundle's format as a verifier reads it (A2 §11.2–§11.4): its own format
// versions, the regulatory standing it carries inside its signed bytes, its node groups and member set, the two
// members outside the hashed bytes, and the rules-hash construction a certificate node is held to. The registry's
// assembler builds the document from these same names, so the bundle a third party checks is
// the bundle the registry signed (A2 §10.1).
package bundlefmt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/CarboniBank/green-verifier/canonical"
)

// SV is the bundle document's own format version (A2 §11.2), the one the registry's assembler writes and the only one
// a verifier reads. 3 since the bundle carries a cited storage certificate's chain — the `storage` member and the
// `storage_inputs` and `colouring_cancellations` groups (decision-log E341) — over 2's ingest nodes stating
// `operator_key_custody` (decision-log E303). A bundle of any other `sv` is refused, never judged by the shape an
// earlier format had: the registry chooses the `sv`, and an earlier one states less. The pre-images inside carry their
// own `sv`.
const SV = 3

// Custodies are the values an ingest node's `operator_key_custody` takes.
var Custodies = []string{"OPERATOR", "CARBONI"}

// The regulatory standing the artefact carries inside its signed bytes (A2 §11, BR-CBAM-03): what it is and what it
// is not, so stripping the disclaimer breaks the signature. The sentence is A2 §11.3's vector's, verbatim.
const (
	StandingIs        = "CORROBORATING_DATA_SOURCE"
	StandingIsNot     = "CBAM_SUBMISSION"
	StandingStatement = "This bundle is a corroborating data source under Annex II A.3.5 of Implementing Regulation (EU) 2025/2547, named in a monitoring plan under Annex II A.5 item 18 and feeding Annex IV fields 12, 32 and 33. It is not a CBAM declaration or submission, it is not a verification report, and it does not by itself satisfy Annex II D.4.3."
)

// Groups are the node groups, in the order the assembler reads them (the document's own order is JCS's): the six the
// statement's cited set derives, and the two a cited storage certificate's colouring cone derives — its input
// certificates and their colouring cancellations, kept apart from the cited set's so that set's composition (B6)
// stays the statement's alone.
var Groups = []string{"gc_batches", "cancellations", "ingest_batches", "accreditation_acts", "policy_versions", "grid_emission_factors",
	"storage_inputs", "colouring_cancellations"}

// GroupTopic is the topic letter each node group anchors on (A2 §11.2): a node naming any other topic is refused before
// any read of it, by both bundle walks. Topic R is EgyptERA's, reached from its genesis epoch by the succession chain.
var GroupTopic = map[string]string{"gc_batches": "B", "cancellations": "B", "ingest_batches": "A",
	"accreditation_acts": "R", "policy_versions": "D", "grid_emission_factors": "D",
	"storage_inputs": "B", "colouring_cancellations": "B"}

// Excluded are the two members outside the hashed bytes (A2 §11.3): a hash cannot commit to itself, and the
// signature is over the hash. Both are dropped before canonicalization, never emitted as null.
var Excluded = []string{"bundle_hash", "bundle_sig"}

// MemberSet is A2 §11.2's member set, the two excluded members included.
var MemberSet = []string{"sv", "regulatory_standing", "statement", "gc_batches", "cancellations", "ingest_batches",
	"accreditation_acts", "policy_versions", "grid_emission_factors", "storage_inputs", "colouring_cancellations", "storage",
	"ppa", "bundle_hash", "bundle_sig"}

// ErrBundle is a bundle that does not parse or does not hold together.
var ErrBundle = errors.New("evidence bundle")

// HashedOf drops the two excluded members from a served bundle and canonicalizes what is left: the bytes a verifier
// hashes and compares with the `bundle_hash` the document carries (A2 §11.3). The second value is the whole parsed
// document, the excluded members included.
func HashedOf(served []byte) ([]byte, map[string]any, error) {
	v, err := canonical.Parse(served)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the document does not parse: %v", ErrBundle, err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("%w: the document is not an object", ErrBundle)
	}
	full := map[string]any{}
	for k, x := range doc {
		full[k] = x
	}
	for _, k := range Excluded {
		delete(doc, k)
	}
	b, err := canonical.Marshal(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return b, full, nil
}

// Hash is `bundle_hash`: `sha256:<lower hex>` over the hashed bytes.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ErrNoBuildStamp is a rules hash asked for with no build: the construction commits to the build that applied the
// rules, and an empty one would commit to nothing.
var ErrNoBuildStamp = errors.New("no rules_engine_build stamp")

// RulesHash is A1's `rules_hash` construction: SHA-256(JCS(params) ‖ '|' ‖ rules_engine_build), rendered
// `sha256:<lower hex>`.
func RulesHash(params []byte, build string) (string, error) {
	if build == "" {
		return "", ErrNoBuildStamp
	}
	v, err := canonical.Parse(params)
	if err != nil {
		return "", err
	}
	jcs, err := canonical.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(jcs)
	h.Write([]byte{'|'})
	h.Write([]byte(build))
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
