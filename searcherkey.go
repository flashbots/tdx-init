package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The searcher key must be a hybrid post-quantum ML-DSA-44 + Ed25519 key
// (OpenSSH 10.6+, `ssh-keygen -t mldsa44-ed25519`). No other key type is
// accepted, so there is no fallback to classical-only signatures.
const (
	searcherKeyType = "ssh-mldsa44-ed25519"

	// ML-DSA-44 public key (FIPS 204) followed by the Ed25519 public key.
	mldsa44PublicKeySize        = 1312
	ed25519PublicKeySize        = 32
	mldsa44Ed25519PublicKeySize = mldsa44PublicKeySize + ed25519PublicKeySize

	// A valid key line is about 1.9 KB.
	maxKeyRequestSize = 8 * 1024
)

// parseSearcherKey checks an OpenSSH public key line ("<type> <base64>",
// optionally followed by a comment) and returns it in canonical form
// "<type> <base64>" without the comment.
//
// The base64 blob must be an SSH wire-format public key of type
// ssh-mldsa44-ed25519 with a key of exactly the right size, with no
// trailing data and in canonical base64 encoding.
func parseSearcherKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "\r\n") {
		return "", errors.New("key must be a single line")
	}

	fields := strings.Fields(s)
	if len(fields) < 2 {
		return "", errors.New("expected key type and base64 key")
	}
	keyType, b64 := fields[0], fields[1]
	if keyType != searcherKeyType {
		return "", fmt.Errorf("unsupported key type %q", keyType)
	}

	blob, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("invalid base64: %v", err)
	}
	if base64.StdEncoding.EncodeToString(blob) != b64 {
		return "", errors.New("non-canonical base64")
	}

	r := bytes.NewReader(blob)
	wireType, err := readSSHString(r)
	if err != nil {
		return "", fmt.Errorf("reading key type: %v", err)
	}
	if string(wireType) != searcherKeyType {
		return "", fmt.Errorf("key blob type %q does not match %q", wireType, searcherKeyType)
	}
	pk, err := readSSHString(r)
	if err != nil {
		return "", fmt.Errorf("reading public key: %v", err)
	}
	if len(pk) != mldsa44Ed25519PublicKeySize {
		return "", fmt.Errorf("public key is %d bytes, expected %d", len(pk), mldsa44Ed25519PublicKeySize)
	}
	if r.Len() != 0 {
		return "", errors.New("trailing data after public key")
	}

	return keyType + " " + b64, nil
}

// readSSHString reads an RFC 4251 "string": a uint32 length and that many bytes.
func readSSHString(r *bytes.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if int64(n) > int64(r.Len()) {
		return nil, errors.New("length exceeds data")
	}
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil && n > 0 {
		return nil, err
	}
	return b, nil
}
