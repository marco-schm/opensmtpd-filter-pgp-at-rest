package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// transact runs one SMTP transaction and returns everything the filter wrote.
func transact(t *testing.T, f *filter, out *bytes.Buffer, sid string, recipients, message []string) string {
	t.Helper()
	out.Reset()
	event := func(line string) {
		t.Helper()
		if err := f.handle(line); err != nil {
			t.Fatal(err)
		}
	}
	event("report|0.7|1|smtp-in|tx-begin|" + sid + "|m")
	for _, r := range recipients {
		event("report|0.7|1|smtp-in|tx-rcpt|" + sid + "|m|ok|" + r)
	}
	event("filter|0.7|1|smtp-in|data|" + sid + "|t")
	if strings.Contains(out.String(), "|reject|") {
		return out.String()
	}
	for _, line := range append(append([]string{}, message...), ".") {
		event("filter|0.7|1|smtp-in|data-line|" + sid + "|t|" + line)
	}
	event("filter|0.7|1|smtp-in|commit|" + sid + "|t")
	return out.String()
}

// deliveredMessage extracts the message that smtpd would store.
func deliveredMessage(out string) string {
	var b strings.Builder
	for _, line := range strings.Split(out, "\n") {
		if p := strings.SplitN(line, "|", 4); p[0] == "filter-dataline" && p[3] != "." {
			b.WriteString(strings.TrimPrefix(p[3], ".") + "\r\n")
		}
	}
	return b.String()
}

type testKeys struct {
	gpg, home string
	config    Config
}

func (k testKeys) run(t *testing.T, stdin string, args ...string) (string, string) {
	t.Helper()
	cmd := exec.Command(k.gpg, append([]string{"--homedir", k.home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(stdin)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("gpg %v: %v\n%s", args, err, stderr.String())
	}
	return out.String(), stderr.String()
}

func (k testKeys) decrypt(t *testing.T, message string) string {
	t.Helper()
	start := strings.Index(message, "-----BEGIN PGP MESSAGE-----")
	if start < 0 {
		t.Fatalf("not encrypted:\n%s", message)
	}
	cmd := exec.Command(k.gpg, "--homedir", k.home, "--batch", "--status-fd", "2", "--decrypt")
	cmd.Stdin = strings.NewReader(message[start:])
	var out, status bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &status
	// With hidden key IDs, GnuPG exits with 2 after trying another secret key
	// first, even if decryption succeeds. Its status output is authoritative.
	if err := cmd.Run(); !strings.Contains(status.String(), "[GNUPG:] DECRYPTION_OKAY") {
		t.Fatalf("decryption failed: %v\n%s", err, status.String())
	}
	return out.String()
}

// newTestKeys creates throwaway keys for alice and bob. It also points TMPDIR
// to an empty directory, so that tests can check for leftovers.
func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed")
	}
	home, err := os.MkdirTemp("/tmp", "pgp-test-") // agent socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	k := testKeys{gpg: gpg, home: home, config: Config{GPG: gpg, MaxBytes: 1 << 20, MaxSessions: 2, keys: map[string]Recipient{}}}
	for _, user := range []string{"alice@example.org", "bob@example.org"} {
		k.run(t, "", "--quick-gen-key", user, "default", "default", "never")
		cert, _ := k.run(t, "", "--armor", "--export", user)
		list, _ := k.run(t, "", "--with-colons", "--list-keys", user)
		fpr := strings.Split(list[strings.Index(list, "\nfpr:"):], ":")[9]
		file := filepath.Join(home, user+".asc")
		if err := os.WriteFile(file, []byte(cert), 0600); err != nil {
			t.Fatal(err)
		}
		r := Recipient{KeyFile: file, Fingerprint: fpr, key: []byte(cert)}
		if err := (cryptoEngine{binary: gpg}).validateKey(r); err != nil {
			t.Fatal(err)
		}
		k.config.keys[user] = r
	}
	t.Setenv("TMPDIR", t.TempDir())
	return k
}

func TestAmbiguousRecipientsAreRejected(t *testing.T) {
	var out bytes.Buffer
	c := Config{MaxBytes: 1024, MaxSessions: 2, keys: map[string]Recipient{"alice@example.org": {}}}
	f := newFilter(c, cryptoEngine{}, &out)
	if err := f.register(); err != nil || !strings.Contains(out.String(), "register|filter|smtp-in|rcpt-to\n") {
		t.Fatalf("rcpt-to not registered: %v", err)
	}
	// 249 bytes of source route: smtpd delivers to alice but reports nothing.
	long := strings.Repeat("a", 249) + ":alice@example.org"
	for _, address := range []string{"x:alice@example.org", "@relay:alice@example.org", "alice", "alice@", "@example.org", "", long, strings.Repeat("a", 243) + "@example.org"} {
		out.Reset()
		if err := f.handle("filter|0.7|1|smtp-in|rcpt-to|s|t|" + address); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(out.String(), "filter-result|s|t|reject|553 ") {
			t.Errorf("%q accepted: %s", address, out.String())
		}
		if _, protected, configured := c.selectRecipient(address); !protected || configured {
			t.Errorf("%q does not fail closed", address)
		}
	}
	for _, address := range []string{"alice@example.org", "a|b|c@example.org", strings.Repeat("a", 242) + "@example.org"} {
		out.Reset()
		if err := f.handle("filter|0.7|1|smtp-in|rcpt-to|s|t|" + address); err != nil {
			t.Fatal(err)
		}
		if out.String() != "filter-result|s|t|proceed\n" {
			t.Errorf("%q rejected: %s", address, out.String())
		}
	}
}

func TestIdleSessionsDoNotBlockMail(t *testing.T) {
	c := Config{MaxBytes: 1024, MaxSessions: 1, keys: map[string]Recipient{"alice@example.org": {}}}
	var out bytes.Buffer
	f := newFilter(c, cryptoEngine{}, &out)
	for i := range 50 {
		if err := f.handle(fmt.Sprintf("report|0.7|1|smtp-in|tx-begin|idle%d|m", i)); err != nil {
			t.Fatal(err)
		}
	}
	if got := transact(t, f, &out, "s", []string{"public@example.net"}, []string{"", "body"}); !strings.Contains(got, "filter-result|s|t|proceed\nfilter-dataline") {
		t.Fatalf("mail blocked by idle sessions: %s", got)
	}
}

func TestBufferedDataIsBoundedAndReleased(t *testing.T) {
	c := Config{MaxBytes: 1024, MaxSessions: 2, keys: map[string]Recipient{"alice@example.org": {}}}
	var out bytes.Buffer
	f := newFilter(c, cryptoEngine{}, &out)
	line := strings.Repeat("a", 998)
	open := func(sid string) {
		for _, event := range []string{"report|0.7|1|smtp-in|tx-begin|" + sid + "|m", "report|0.7|1|smtp-in|tx-rcpt|" + sid + "|m|ok|alice@example.org",
			"filter|0.7|1|smtp-in|data|" + sid + "|t", "filter|0.7|1|smtp-in|data-line|" + sid + "|t|" + line} {
			if err := f.handle(event); err != nil {
				t.Fatal(err)
			}
		}
	}
	open("a")
	open("b")
	if f.buffered != 2000 {
		t.Fatalf("buffered=%d", f.buffered)
	}
	open("e")
	if f.buffered != 2000 || !f.sessions["e"].exhausted {
		t.Fatalf("budget exceeded: buffered=%d", f.buffered)
	}
	if got := transact(t, f, &out, "c", []string{"alice@example.org"}, []string{line}); !strings.Contains(got, "|reject|451 ") || strings.Contains(got, line) {
		t.Fatalf("budget not enforced: %s", got)
	}
	if got := transact(t, f, &out, "d", []string{"alice@example.org"}, []string{line, line}); !strings.Contains(got, "|reject|") {
		t.Fatalf("oversized message accepted: %s", got)
	}
	for _, event := range []string{"report|0.7|1|smtp-in|tx-reset|a|m", "report|0.7|1|smtp-in|link-disconnect|b", "report|0.7|1|smtp-in|link-disconnect|e"} {
		if err := f.handle(event); err != nil {
			t.Fatal(err)
		}
	}
	if f.buffered != 0 || len(f.sessions) != 0 {
		t.Fatalf("leaked buffered=%d sessions=%d", f.buffered, len(f.sessions))
	}
}

func TestLateDataLineDoesNotStopFilter(t *testing.T) {
	var out bytes.Buffer
	f := newFilter(Config{MaxBytes: 1024, MaxSessions: 1}, cryptoEngine{}, &out)
	for _, line := range []string{"late", "."} {
		if err := f.handle("filter|0.7|1|smtp-in|data-line|gone|t|" + line); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("answered a finished transaction: %s", out.String())
	}
	if err := f.handle("filter|0.7|1|smtp-in|commit|gone|t"); err != nil || !strings.Contains(out.String(), "|reject|451 ") {
		t.Fatalf("commit did not fail closed: %v %s", err, out.String())
	}
}

func TestCleartextNextToCiphertextIsNotPassedThrough(t *testing.T) {
	mail := string(encryptedMailForTest(syntheticPacket(), ""))
	replace := func(old, new string) string {
		if !strings.Contains(mail, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(mail, old, new, 1)
	}
	const data = "Content-Type: application/octet-stream"
	for name, raw := range map[string]string{
		"second terminator":    mail + "SECRET\r\n--abc--\r\n",
		"armor equals line":    replace("-----END", "=SECRETSECRET\r\n-----END"),
		"armor header":         replace("MESSAGE-----\r\n\r\n", "MESSAGE-----\r\nComment: SECRET\r\n\r\n"),
		"long control part":    replace("Version: 1\r\n", "Version: 1"+strings.Repeat("\r\n", 600)+"SECRET\r\n"),
		"unknown part header":  replace(data, "X-Note: SECRET\r\n"+data),
		"part description":     replace(data, "Content-Description: SECRET\r\n"+data),
		"part filename":        replace(data, "Content-Disposition: inline; filename=SECRET\r\n"+data),
		"part type parameter":  replace(data, data+"; note=SECRET"),
		"third part":           replace("--abc--", "--abc\r\n\r\nSECRET\r\n--abc--"),
		"text after delimiter": replace("--abc\r\n", "--abc SECRET\r\n"),
	} {
		headers, body, err := parseMessage([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := encryptedPGPMIME(headers, body); ok || err != nil {
			t.Errorf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}

func TestCommonEncryptedMailIsUnchanged(t *testing.T) {
	raw := string(encryptedMailForTest(syntheticPacket(), ""))
	raw = strings.Replace(raw, "\r\n\r\n--abc", "\r\n\r\nThis is an OpenPGP/MIME encrypted message (RFC 2440 and 3156)\r\n--abc", 1)
	raw = strings.Replace(raw, "Content-Type: application/pgp-encrypted\r\n", "Content-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n", 1)
	raw = strings.Replace(raw, "Content-Type: application/octet-stream\r\n", "Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n", 1)
	raw = strings.Replace(raw, "\r\n-----END", "\r\n=AbC1\r\n-----END", 1)
	out, changed, err := transform([]byte(raw), nil, cryptoEngine{})
	if err != nil || changed || string(out) != raw {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

func TestContentTypeKeepsOriginalText(t *testing.T) {
	const signals = "; hp=cipher; protected-headers=v1"
	for input, want := range map[string]string{
		"multipart/mixed; boundary=a=b":        "multipart/mixed; boundary=a=b" + signals,
		"text/plain; name=a b.txt;":            "text/plain; name=a b.txt" + signals,
		"multipart/mixed; boundary=\"\xfc1\"":  "multipart/mixed; boundary=\"\xfc1\"" + signals,
		" ; ":                                  "text/plain; charset=us-ascii" + signals,
		"text/plain; hp=clear; charset=utf-8;": "text/plain; charset=utf-8" + signals,
	} {
		if got := addHP(input); got != want {
			t.Errorf("addHP(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestEncryptedMessageDisclosesNoExtraData(t *testing.T) {
	k := newTestKeys(t)
	var out bytes.Buffer
	f := newFilter(k.config, cryptoEngine{binary: k.gpg}, &out)
	message := []string{"From: carol@example.net", "Subject: SECRET", "Bcc: hidden@example.org,", "\tfolded@example.org", "Resent-Bcc: hidden@example.org",
		"X-Spam-Report: preview SECRET", "Content-Type: multipart/mixed; boundary=a=b", "", "..dot", ".x", "SECRET body"}
	stored := deliveredMessage(transact(t, f, &out, "s", []string{"alice@example.org", "bob@example.org"}, message))
	if strings.Contains(stored, "SECRET") || !strings.Contains(stored, "From: carol@example.net\r\n") {
		t.Fatalf("wrong visible content:\n%s", stored)
	}
	plain := k.decrypt(t, stored)
	for _, want := range []string{"Subject: SECRET\r\n", "X-Spam-Report: preview SECRET\r\n", "HP-Outer: From: carol@example.net\r\n", "boundary=a=b; hp=cipher", "\r\n\r\n.dot\r\nx\r\nSECRET body\r\n"} {
		if !strings.Contains(plain, want) {
			t.Errorf("missing %q in:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "HP-Outer: X-Spam-Report") {
		t.Error("hidden header declared visible")
	}
	if strings.Contains(plain, "hidden@") || strings.Contains(plain, "folded@") {
		t.Errorf("Bcc disclosed:\n%s", plain)
	}
	packets, _ := k.run(t, stored[strings.Index(stored, "-----BEGIN"):], "--list-only", "--list-packets")
	if n := strings.Count(packets, "keyid 0000000000000000"); n != 2 {
		t.Errorf("%d of 2 key IDs hidden:\n%s", n, packets)
	}
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) != 0 {
		t.Errorf("temporary files left: %v %v", left, err)
	}
}

func TestUnusualEncryptedMailIsEncryptedAgain(t *testing.T) {
	k := newTestKeys(t)
	raw := strings.Replace(string(encryptedMailForTest(syntheticPacket(), "")), "MESSAGE-----\r\n\r\n", "MESSAGE-----\r\nVersion: GnuPG v2\r\n\r\n", 1)
	out, changed, err := transform([]byte(raw), []Recipient{k.config.keys["alice@example.org"]}, cryptoEngine{binary: k.gpg})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if plain := k.decrypt(t, string(out)); !strings.Contains(plain, "Version: GnuPG v2\r\n") {
		t.Fatalf("original message lost:\n%s", plain)
	}
}

// TestRunPinsKeysInMemory covers startup from a real configuration. The key
// file and temporary directory are emptied before the first message arrives.
func TestRunPinsKeysInMemory(t *testing.T) {
	k := newTestKeys(t)
	alice := k.config.keys["alice@example.org"]
	data, err := json.Marshal(map[string]any{"gpg": k.gpg, "recipients": map[string]Recipient{"alice@example.org": alice}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(k.home, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, engine, err := prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alice.KeyFile); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) != 0 {
		t.Fatalf("startup depends on temporary files: %v %v", left, err)
	}
	var out bytes.Buffer
	stored := deliveredMessage(transact(t, newFilter(c, engine, &out), &out, "s", []string{"alice@example.org"}, []string{"Subject: x", "", "body"}))
	if plain := k.decrypt(t, stored); !strings.Contains(plain, "\r\n\r\nbody\r\n") {
		t.Fatalf("wrong plaintext:\n%s", plain)
	}
}
