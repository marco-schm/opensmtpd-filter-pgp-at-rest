package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"strings"
)

type header struct{ name, raw, value string }

func parseMessage(raw []byte) ([]header, []byte, error) {
	if bytes.Contains(raw, []byte("\x00")) || bytes.Contains(raw, []byte("\r\r")) {
		return nil, nil, errors.New("invalid message bytes")
	}
	sep := bytes.Index(raw, []byte("\r\n\r\n"))
	if sep < 0 || sep > 128<<10 {
		return nil, nil, errors.New("missing or oversized message headers")
	}
	lines := strings.Split(string(raw[:sep]), "\r\n")
	var headers []header
	for _, line := range lines {
		if len(line) > 998 {
			return nil, nil, errors.New("oversized header line")
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if len(headers) == 0 {
				return nil, nil, errors.New("orphan header continuation")
			}
			headers[len(headers)-1].raw += "\r\n" + line
			headers[len(headers)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 1 {
			return nil, nil, errors.New("malformed header")
		}
		name := line[:idx]
		for _, ch := range name {
			if ch < 33 || ch > 126 || ch == ':' {
				return nil, nil, errors.New("invalid header name")
			}
		}
		headers = append(headers, header{name: strings.ToLower(name), raw: line, value: strings.TrimSpace(line[idx+1:])})
	}
	return headers, raw[sep+4:], nil
}

func oneHeader(headers []header, name string) (string, error) {
	value := ""
	seen := false
	for _, h := range headers {
		if h.name == name {
			if seen {
				return "", fmt.Errorf("duplicate %s", name)
			}
			value, seen = h.value, true
		}
	}
	return value, nil
}

// knownPreambles and knownPartHeaders list the fixed texts that common PGP/MIME
// clients put outside the ciphertext. Any other text there could be cleartext.
var knownPreambles = map[string]bool{
	"": true,
	"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)": true,
	"This is an OpenPGP/MIME encrypted message (RFC 2440 and 3156)": true,
}

var knownPartHeaders = map[string]map[string]bool{
	"content-description": {
		"pgp/mime version identification":  true,
		"pgp/mime versions identification": true,
		"openpgp encrypted message":        true,
	},
	"content-transfer-encoding": {"7bit": true, "8bit": true, "binary": true},
}

var knownFilenames = map[string]bool{"encrypted.asc": true, "msg.asc": true, "openpgp-encrypted-message.asc": true}

// encryptedPGPMIME reports whether a message is PGP/MIME without any cleartext
// outside the ciphertext. Everything else, including an unusual or malformed
// encrypted message, is an ordinary message that the caller must encrypt.
func encryptedPGPMIME(headers []header, body []byte) (bool, error) {
	ct, err := oneHeader(headers, "content-type")
	if err != nil {
		return false, err
	}
	cte, err := oneHeader(headers, "content-transfer-encoding")
	if err != nil {
		return false, err
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || mt != "multipart/encrypted" || params["boundary"] == "" ||
		!strings.EqualFold(params["protocol"], "application/pgp-encrypted") {
		return false, nil
	}
	if cte != "" && !knownPartHeaders["content-transfer-encoding"][strings.ToLower(cte)] {
		return false, nil
	}
	sections, ok := splitMIME(string(body), params["boundary"])
	if !ok || !knownPreambles[strings.TrimSpace(sections[0])] || strings.TrimSpace(sections[3]) != "" {
		return false, nil
	}
	control, ok := partContent(sections[1], "application/pgp-encrypted")
	if !ok || strings.TrimSpace(control) != "Version: 1" {
		return false, nil
	}
	armored, ok := partContent(sections[2], "application/octet-stream")
	return ok && validateArmor([]byte(armored)) == nil, nil
}

// splitMIME returns preamble, two parts, and epilogue. It requires exactly two
// opening delimiters followed by one closing delimiter.
func splitMIME(body, boundary string) ([4]string, bool) {
	var sections [4]string
	section, start, pos := 0, 0, 0
	for pos < len(body) {
		next := len(body)
		if i := strings.Index(body[pos:], "\r\n"); i >= 0 {
			next = pos + i + 2
		}
		if line := body[pos:next]; strings.HasPrefix(line, "--"+boundary) {
			want := "--" + boundary
			if section == 2 {
				want += "--"
			}
			if section > 2 || strings.TrimRight(line, " \t\r\n") != want {
				return sections, false
			}
			sections[section] = body[start:pos]
			section++
			start = next
		}
		pos = next
	}
	sections[3] = body[start:]
	return sections, section == 3
}

// partContent returns the body of a MIME part whose headers have the wanted
// type and carry no text of the sender's choosing.
func partContent(part, mediaType string) (string, bool) {
	headers, content, err := parseMessage([]byte(part))
	if err != nil {
		return "", false
	}
	seen := make(map[string]bool)
	for _, h := range headers {
		if seen[h.name] {
			return "", false
		}
		seen[h.name] = true
		switch h.name {
		case "content-type", "content-disposition":
			// ParseMediaType also accepts a disposition.
			mt, params, err := mime.ParseMediaType(h.value)
			if err != nil {
				return "", false
			}
			param := "name"
			if h.name == "content-type" {
				if mt != mediaType {
					return "", false
				}
			} else {
				param = "filename"
				if mt != "inline" && mt != "attachment" {
					return "", false
				}
			}
			for name, value := range params {
				if name != param || !knownFilenames[strings.ToLower(value)] {
					return "", false
				}
			}
		default:
			if !knownPartHeaders[h.name][strings.ToLower(h.value)] {
				return "", false
			}
		}
	}
	return string(content), seen["content-type"]
}

func validateArmor(data []byte) error {
	s := strings.TrimSpace(string(data))
	const begin, end = "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"
	if !strings.HasPrefix(s, begin) || !strings.HasSuffix(s, end) {
		return errors.New("invalid PGP armor")
	}
	inside := strings.TrimSuffix(strings.TrimPrefix(s, begin), end)
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(inside, "\r\n", "\n")), "\n")
	// Only the last line may be a checksum: "=" and four base64 characters.
	if last := strings.TrimSpace(lines[len(lines)-1]); strings.HasPrefix(last, "=") {
		if _, err := base64.StdEncoding.DecodeString(last[1:]); err != nil || len(last) != 5 {
			return errors.New("invalid PGP armor checksum")
		}
		lines = lines[:len(lines)-1]
	}
	var encoded strings.Builder
	for _, line := range lines {
		// Armor headers and any other text are not valid base64.
		encoded.WriteString(strings.TrimSpace(line))
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded.String())
	if err != nil || len(decoded) < 16 {
		return errors.New("invalid PGP packet encoding")
	}
	return validatePackets(decoded)
}

// Accept only a public-key encrypted session key followed by encrypted data.
// Packet syntax cannot prove decryptability or integrity without a secret key.
func validatePackets(data []byte) error {
	keyPackets := 0
	for len(data) > 0 {
		b := data[0]
		if b&0x80 == 0 {
			return errors.New("invalid OpenPGP packet header")
		}
		var tag int
		var length uint64
		var head int
		if b&0x40 != 0 {
			tag = int(b & 0x3f)
			if len(data) < 2 {
				return errors.New("truncated OpenPGP packet")
			}
			n := data[1]
			switch {
			case n < 192:
				length, head = uint64(n), 2
			case n < 224:
				if len(data) < 3 {
					return errors.New("truncated OpenPGP packet")
				}
				length, head = uint64(n-192)<<8+uint64(data[2])+192, 3
			case n == 255:
				if len(data) < 6 {
					return errors.New("truncated OpenPGP packet")
				}
				length = uint64(data[2])<<24 | uint64(data[3])<<16 | uint64(data[4])<<8 | uint64(data[5])
				head = 6
			default:
				if (tag != 18 && tag != 20) || keyPackets == 0 {
					return errors.New("unexpected partial OpenPGP packet")
				}
				offset := 1
				var total uint64
				for {
					if offset >= len(data) {
						return errors.New("truncated partial OpenPGP packet")
					}
					var chunk uint64
					var headerLen int
					more := false
					n = data[offset]
					switch {
					case n < 192:
						chunk, headerLen = uint64(n), 1
					case n < 224:
						if offset+1 >= len(data) {
							return errors.New("truncated partial OpenPGP packet")
						}
						chunk, headerLen = uint64(n-192)<<8+uint64(data[offset+1])+192, 2
					case n < 255:
						chunk, headerLen, more = uint64(1)<<(n&31), 1, true
					default:
						if offset+4 >= len(data) {
							return errors.New("truncated partial OpenPGP packet")
						}
						chunk = uint64(data[offset+1])<<24 | uint64(data[offset+2])<<16 | uint64(data[offset+3])<<8 | uint64(data[offset+4])
						headerLen = 5
					}
					if chunk > uint64(len(data)-offset-headerLen) {
						return errors.New("truncated partial OpenPGP packet body")
					}
					offset += headerLen + int(chunk)
					total += chunk
					if !more {
						break
					}
				}
				if total < 16 || offset != len(data) {
					return errors.New("invalid partial encrypted data packet")
				}
				return nil
			}
		} else {
			tag = int((b >> 2) & 0x0f)
			switch b & 3 {
			case 0:
				if len(data) < 2 {
					return errors.New("truncated OpenPGP packet")
				}
				length, head = uint64(data[1]), 2
			case 1:
				if len(data) < 3 {
					return errors.New("truncated OpenPGP packet")
				}
				length, head = uint64(data[1])<<8|uint64(data[2]), 3
			case 2:
				if len(data) < 5 {
					return errors.New("truncated OpenPGP packet")
				}
				length = uint64(data[1])<<24 | uint64(data[2])<<16 | uint64(data[3])<<8 | uint64(data[4])
				head = 5
			default:
				return errors.New("indeterminate OpenPGP packet length unsupported")
			}
		}
		if length == 0 || length > uint64(len(data)-head) {
			return errors.New("truncated OpenPGP packet body")
		}
		packet := data[head : head+int(length)]
		data = data[head+int(length):]
		switch tag {
		case 1:
			if keyPackets >= 32 || len(packet) < 10 || (packet[0] != 3 && packet[0] != 6) {
				return errors.New("unsupported public-key session packet")
			}
			keyPackets++
		case 18, 20:
			if keyPackets == 0 || len(packet) < 16 || len(data) != 0 {
				return errors.New("invalid encrypted data packet")
			}
			return nil
		default:
			return errors.New("unexpected OpenPGP packet type")
		}
	}
	return errors.New("OpenPGP encrypted data packet missing")
}

// addHP returns the content type with protected-header parameters. It appends
// them to the original text, because re-encoding could alter a boundary and
// common malformed values must not make mail undeliverable.
func addHP(contentType string) string {
	const signals = "; hp=cipher; protected-headers=v1"
	contentType = strings.TrimRight(contentType, "; \t\r\n")
	if strings.TrimSpace(contentType) == "" {
		return "text/plain; charset=us-ascii" + signals
	}
	mt, params, err := mime.ParseMediaType(contentType)
	_, hasHP := params["hp"]
	_, hasPH := params["protected-headers"]
	if err == nil && (hasHP || hasPH) {
		params["hp"] = "cipher"
		params["protected-headers"] = "v1"
		if formatted := mime.FormatMediaType(mt, params); formatted != "" {
			return formatted
		}
	}
	return contentType + signals
}

// visibleHeader lists the fields that routing, loop detection, threading, and
// mail sorting need in cleartext. All others may repeat message content, as
// spam reports do, and appear only inside the encrypted part.
func visibleHeader(name string) bool {
	switch name {
	case "from", "sender", "reply-to", "to", "cc", "date", "message-id", "in-reply-to", "references",
		"received", "return-path", "delivered-to", "x-original-to", "envelope-to", "x-loop",
		"resent-from", "resent-sender", "resent-to", "resent-cc", "resent-date", "resent-message-id",
		"authentication-results", "arc-authentication-results", "received-spf",
		"auto-submitted", "precedence",
		"x-spam", "x-spam-flag", "x-spam-level", "x-spam-score", "x-spam-status":
		return true
	}
	return strings.HasPrefix(name, "list-")
}

func transform(raw []byte, recipients []Recipient, engine cryptoEngine) ([]byte, bool, error) {
	headers, body, err := parseMessage(raw)
	if err != nil {
		return nil, false, err
	}
	if _, err := oneHeader(headers, "content-transfer-encoding"); err != nil {
		return nil, false, err
	}
	already, err := encryptedPGPMIME(headers, body)
	if err != nil {
		return nil, false, err
	}
	if already {
		return raw, false, nil
	}
	for _, h := range headers {
		if h.name == "hp-outer" {
			return nil, false, errors.New("untrusted HP-Outer header")
		}
		if len(strings.SplitN(h.raw, "\r\n", 2)[0]) > 985 {
			return nil, false, errors.New("header too long for protected copy")
		}
	}
	if _, err := oneHeader(headers, "subject"); err != nil {
		return nil, false, err
	}
	ct, err := oneHeader(headers, "content-type")
	if err != nil {
		return nil, false, err
	}
	hpCT := addHP(ct)
	var inner, outer bytes.Buffer
	var haveCT, haveSubject bool
	for _, h := range headers {
		switch h.name {
		case "content-type":
			haveCT = true
			inner.WriteString("Content-Type: " + hpCT + "\r\n")
		case "subject":
			haveSubject = true
			inner.WriteString(h.raw + "\r\n")
			outer.WriteString("Subject: [...]\r\n")
		case "bcc", "resent-bcc":
			// smtpd cannot strip these once they are encrypted.
		default:
			inner.WriteString(h.raw + "\r\n")
			if visibleHeader(h.name) {
				outer.WriteString(h.raw + "\r\n")
				inner.WriteString("HP-Outer: " + h.raw + "\r\n")
			}
		}
	}
	if !haveCT {
		inner.WriteString("Content-Type: " + hpCT + "\r\n")
	}
	if !haveSubject {
		outer.WriteString("Subject: [...]\r\n")
	}
	inner.WriteString("HP-Outer: Subject: [...]\r\n\r\n")
	inner.Write(body)
	ciphertext, err := engine.encrypt(inner.Bytes(), recipients)
	if err != nil {
		return nil, false, err
	}
	var nonce [18]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, false, err
	}
	boundary := "pgp-" + base64.RawURLEncoding.EncodeToString(nonce[:])
	outer.WriteString("MIME-Version: 1.0\r\n")
	outer.WriteString("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"" + boundary + "\"\r\n\r\n")
	outer.WriteString("--" + boundary + "\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n")
	outer.WriteString("--" + boundary + "\r\nContent-Type: application/octet-stream\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n")
	armorLines := bytes.ReplaceAll(ciphertext, []byte("\r\n"), []byte("\n"))
	outer.Write(bytes.ReplaceAll(bytes.TrimRight(armorLines, "\n"), []byte("\n"), []byte("\r\n")))
	outer.WriteString("\r\n")
	outer.WriteString("--" + boundary + "--\r\n")
	return outer.Bytes(), true, nil
}
