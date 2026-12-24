package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type cryptoEngine struct{ binary string }

// workspace writes the pinned certificates to a new private directory, which
// also serves as the GnuPG home. It lives only for one GnuPG invocation because
// periodic cleanup jobs delete long-lived files from the temporary directory.
func workspace(recipients []Recipient) (home string, files []string, err error) {
	home, err = os.MkdirTemp("", "pgp-at-rest-")
	if err != nil {
		return "", nil, err
	}
	for i, r := range recipients {
		if len(r.key) == 0 {
			os.RemoveAll(home)
			return "", nil, errors.New("recipient key not loaded")
		}
		file := filepath.Join(home, fmt.Sprintf("recipient-%d.asc", i))
		if err := os.WriteFile(file, r.key, 0600); err != nil {
			os.RemoveAll(home)
			return "", nil, err
		}
		files = append(files, file)
	}
	return home, files, nil
}

func (g cryptoEngine) validateKey(r Recipient) error {
	home, files, err := workspace([]Recipient{r})
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.binary, "--homedir", home, "--no-options", "--batch", "--no-tty", "--no-keyring", "--with-colons", "--show-keys", files[0])
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("cannot inspect key: %w", err)
	}
	var pubs int
	var primary, encryptionOK bool
	lastRecord := ""
	now := time.Now().Unix()
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 10 {
			continue
		}
		switch fields[0] {
		case "pub":
			if len(fields) < 12 {
				return errors.New("malformed primary key listing")
			}
			pubs++
			lastRecord = "pub"
			if strings.ContainsAny(fields[1], "re") || expired(fields[6], now) {
				return errors.New("primary key revoked or expired")
			}
			if strings.ContainsAny(fields[11], "eE") {
				encryptionOK = true
			}
		case "sub":
			if len(fields) < 12 {
				return errors.New("malformed subkey listing")
			}
			lastRecord = "sub"
			if !strings.ContainsAny(fields[1], "re") && !expired(fields[6], now) && strings.ContainsAny(fields[11], "eE") {
				encryptionOK = true
			}
		case "fpr":
			if lastRecord == "pub" && strings.EqualFold(fields[9], r.Fingerprint) {
				primary = true
			}
		}
	}
	if pubs != 1 || !primary || !encryptionOK {
		return errors.New("key file must contain one pinned, usable encryption certificate")
	}
	return nil
}

func expired(value string, now int64) bool {
	if value == "" {
		return false
	}
	var seconds int64
	if _, err := fmt.Sscan(value, &seconds); err != nil {
		return true
	}
	return seconds <= now
}

func (g cryptoEngine) encrypt(plain []byte, recipients []Recipient) ([]byte, error) {
	home, files, err := workspace(recipients)
	if err != nil {
		return nil, fmt.Errorf("cannot prepare recipient keys: %w", err)
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"--homedir", home, "--no-options", "--batch", "--no-tty", "--no-keyring", "--armor", "--output", "-"}
	if len(files) > 1 {
		// Key IDs would disclose blind-copied recipients to each other.
		args = append(args, "--throw-keyids")
	}
	args = append(args, "--encrypt")
	for _, file := range files {
		args = append(args, "--recipient-file", file)
	}
	cmd := exec.CommandContext(ctx, g.binary, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(plain)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg encryption failed: %w", err)
	}
	if out.Len() == 0 || !bytes.HasPrefix(out.Bytes(), []byte("-----BEGIN PGP MESSAGE-----")) {
		return nil, errors.New("gpg returned no armored ciphertext")
	}
	return out.Bytes(), nil
}
