package trustroot

import (
	"errors"
	"strings"
	"testing"
)

func good() Root {
	return Root{SV: 1, SchemeID: "EG-NATIONAL", Network: "testnet",
		IssuerDID:     "did:hedera:testnet:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH_0.0.11125615",
		Topics:        map[string]string{"A": "0.0.11125611", "B": "0.0.11125612", "C": "0.0.11125613", "D": "0.0.11125614", "DID": "0.0.11125615"},
		TopicRGenesis: "0.0.11125620", ERAAccount: "0.0.11125600", ERACustody: CustodyPlaceholder,
		Mirrors: []string{"https://testnet.mirrornode.hedera.com"}}
}

func TestAWellFormedRootPassesAndHashesOverItsJCS(t *testing.T) {
	r := good()
	if err := r.Check(); err != nil {
		t.Fatal(err)
	}
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"era_account":"0.0.11125600","era_custody":"PLACEHOLDER","issuer_did":`) {
		t.Fatalf("not JCS: %s", b)
	}
	h, err := r.Hash()
	if err != nil || !strings.HasPrefix(h, "sha256:") || len(h) != 71 {
		t.Fatalf("hash %q %v", h, err)
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if h2, err := back.Hash(); err != nil || h2 != h {
		t.Fatal("a parsed root does not hash to the root it was written from")
	}
}

// THE REFUSALS BEFORE ANY CHECK (A2 §10.1), each by name: a mock root, a DID that is not the root's DID topic's, and a
// malformed root. Each guard removed turns its case green and this test red.
func TestTheRootRefusalsAreNamed(t *testing.T) {
	mock := good()
	mock.Network = "mock"
	if err := mock.Check(); !errors.Is(err, ErrMock) {
		t.Errorf("a mock root answered %v", err)
	}
	other := good()
	other.IssuerDID = "did:hedera:testnet:z6Mk_0.0.999"
	if err := other.Check(); !errors.Is(err, ErrMismatch) {
		t.Errorf("a DID off the root's DID topic answered %v", err)
	}
	for name, mutate := range map[string]func(*Root){
		"custody":   func(r *Root) { r.ERACustody = "SELF" },
		"no mirror": func(r *Root) { r.Mirrors = nil },
		"http":      func(r *Root) { r.Mirrors = []string{"http://mirror.example"} },
		"topic":     func(r *Root) { r.Topics["C"] = "C" },
		"letters":   func(r *Root) { delete(r.Topics, "A") },
		"sv":        func(r *Root) { r.SV = 2 },
		"genesis":   func(r *Root) { r.TopicRGenesis = "" },
	} {
		r := good()
		r.Topics = map[string]string{"A": "0.0.11125611", "B": "0.0.11125612", "C": "0.0.11125613", "D": "0.0.11125614", "DID": "0.0.11125615"}
		mutate(&r)
		if err := r.Check(); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: answered %v", name, err)
		}
	}
	if _, err := Parse([]byte(`{"sv":1,"extra":true}`)); !errors.Is(err, ErrMalformed) {
		t.Errorf("an unknown member answered %v", err)
	}
}

func TestCustodyIsTheERAsOnMainnetOnly(t *testing.T) {
	if Custody("mainnet") != CustodyERA || Custody("testnet") != CustodyPlaceholder || Custody("local") != CustodyPlaceholder {
		t.Fatal("custody is not keyed on the network as A6 §1.3 states")
	}
}

// THE MIRROR A ROOT PUBLISHES IS PUBLIC AND CARRIES NOTHING SECRET (A2 §10.1): userinfo, an API key in the query, a
// private or literal-IP host and plain http are refused, and a refusal never repeats the credential; a local node's
// loopback mirror is the one private address accepted, and only on network local.
func TestAPublishedMirrorIsPublicAndCarriesNoSecret(t *testing.T) {
	for _, ok := range []string{"https://testnet.mirrornode.hedera.com", "https://mainnet-public.mirrornode.hedera.com/"} {
		if err := CheckMirror(ok, false); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://user:s3cret@mirror.example.com", "https://mirror.example.com/?apikey=s3cret", "https://mirror.example.com/#x",
		"https://mirror.example.com/api/v1", "http://mirror.example.com", "https://10.0.0.5", "https://[fd00::1]",
		"https://169.254.169.254", "https://127.0.0.1:5551", "https://localhost:5551", "https://mirror", "https://mirror.internal",
		"https://mirror.corp.local", "mirror.example.com", "",
	} {
		err := CheckMirror(bad, false)
		if err == nil {
			t.Errorf("%q was accepted", bad)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("the refusal of %q repeats the secret: %v", bad, err)
		}
	}
	if err := CheckMirror("http://localhost:5551", true); err != nil {
		t.Errorf("a local node's loopback mirror was refused: %v", err)
	}
	if err := CheckMirror("http://10.0.0.5:5551", true); err == nil {
		t.Error("a private non-loopback address was accepted on a local node")
	}
	r := good()
	r.Mirrors = []string{"https://key:s3cret@testnet.mirrornode.hedera.com"}
	if err := r.Check(); !errors.Is(err, ErrMalformed) {
		t.Errorf("a root with a credentialed mirror answered %v", err)
	}
}

// THE ROOT NAMES EVERY INDEPENDENT MIRROR, EACH ONCE (A2 §10.1): one is a valid root — its runs are reported
// unwitnessed — and no root is required to name two. One mirror named twice, in any spelling, is not a second source: it
// would witness itself, so the root is refused.
func TestARootNamesEachMirrorOnceAndOneIsEnough(t *testing.T) {
	one := good()
	if err := one.Check(); err != nil {
		t.Fatalf("a testnet root naming one mirror: %v", err)
	}
	two := good()
	two.Mirrors = []string{"https://testnet.mirrornode.hedera.com", "https://mirror.example.com"}
	if err := two.Check(); err != nil {
		t.Fatalf("a root naming two mirrors: %v", err)
	}
	for _, dup := range [][]string{
		{"https://testnet.mirrornode.hedera.com", "https://testnet.mirrornode.hedera.com"},
		{"https://testnet.mirrornode.hedera.com", "https://testnet.mirrornode.hedera.com/"},
		{"https://testnet.mirrornode.hedera.com", "https://TESTNET.mirrornode.hedera.com"},
		{"https://testnet.mirrornode.hedera.com", "https://testnet.mirrornode.hedera.com:443"},
	} {
		r := good()
		r.Mirrors = dup
		if err := r.Check(); !errors.Is(err, ErrMalformed) {
			t.Errorf("%v: answered %v", dup, err)
		}
	}
}
