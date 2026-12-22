package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const testnetRoot = `{"sv":1,"scheme_id":"S","network":"testnet","issuer_did":"did:hedera:testnet:z6Mk_0.0.15",
"topics":{"A":"0.0.11","B":"0.0.12","C":"0.0.13","D":"0.0.14","DID":"0.0.15"},"topic_r_genesis":"0.0.20",
"era_account":"0.0.30","era_custody":"PLACEHOLDER","mirrors":["https://testnet.mirrornode.hedera.com"]}`

// THE CLI REFUSES A MOCK ROOT BY NAME (A2 §10.1, C8.4) and prints its build and the root's hash before anything else;
// a refusal exits 1.
func TestTheCLIRefusesAMockRootByName(t *testing.T) {
	dir := t.TempDir()
	root := write(t, dir, "root.json", strings.Replace(testnetRoot, `"network":"testnet"`, `"network":"mock"`, 1))
	file := write(t, dir, "s.json", `{"statement_id":"x"}`)
	var out, errb bytes.Buffer
	code := run([]string{"--trust-root", root, file}, &out, &errb)
	lines := strings.Split(out.String(), "\n")
	if code != 1 || !strings.Contains(out.String(), "TRUST_ROOT_MOCK") || !strings.HasPrefix(lines[0], "carboni-verify ") ||
		!strings.HasPrefix(lines[1], "trust root sha256:") || !strings.Contains(out.String(), "what this cannot prove") {
		t.Fatalf("exit %d:\n%s\n%s", code, out.String(), errb.String())
	}
}

// Usage errors and a credentialed or private --mirror exit 1 before any read, and the refusal never repeats a secret.
func TestTheCLIRefusesBadArgumentsBeforeAnyRead(t *testing.T) {
	dir := t.TempDir()
	root := write(t, dir, "root.json", testnetRoot)
	file := write(t, dir, "s.json", `{}`)
	for name, args := range map[string][]string{
		"no root":          {file},
		"no file":          {"--trust-root", root},
		"bad kind":         {"--trust-root", root, "receipt", file},
		"secret mirror":    {"--trust-root", root, "--mirror", "https://u:s3cret@mirror.example.com", file},
		"private":          {"--trust-root", root, "--mirror", "https://10.0.0.2", file},
		"no record":        {"--trust-root", root, "--record", filepath.Join(dir, "absent.json"), file},
		"one mirror twice": {"--trust-root", root, "--mirror", "https://mirror.example.com", "--mirror", "https://MIRROR.example.com/", file},
		"bad witness":      {"--trust-root", root, "--witness", write(t, dir, "w.json", `{}`), file},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 {
			t.Errorf("%s: exit %d", name, code)
		}
		if strings.Contains(errb.String()+out.String(), "s3cret") {
			t.Errorf("%s: the refusal repeats the secret", name)
		}
	}
}
