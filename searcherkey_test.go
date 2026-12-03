package main

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
)

// Generated with OpenSSH 10.6p1: ssh-keygen -t mldsa44-ed25519
const testPQKey = "AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAF9mNhjk8y9Zxgnk/ktV4EXQERfP31AFPh8VZrjlmnh1LAI7ZsRfWSWHNZf7y5c1hR6n08DZIBG0MyxzkRkSQjr1eUI2+bVQ3VfeMsDvZy8YUBU7oIpzwm4eXYFwevxsAD9L4CYlvkk4WbCFtKslm4hocQiV2afv1HmXAHV4EgclW6IJxxuiBzY4xPeGtxXs4iD+SXBoFs63EDiSeVsYkVic26sYyDIXVEUJ51iRjX8uEDywQEKY519VG1OVLdE56CN4L8sqQdZe8KSc5wLxE3/mc0Fu+UmtjkamERKDdKyfbwpxXx0gWenRwhcovaTGaLj9CJeVyUwAOjgly6UTS/0sMWkNeDfTf7AAL5jZKR5j1P/IlT0WUuIA0CQugcLh92U2TD6aC/gpTz9+GvaOLACWiygpvNOkbRt2QMRgPRc2MC1O88A3ZzhqDXpXyByXU0Hr8LlPL5bc7TSKo0zfqJnFDNIvpSgqYB4vcs46h3ksZj4dYSdyee6zPARUQYNmsAPop0ldxibl6DBhsKwPJQ+6/4U7jXOeFiMDVRyLBqS6yBqY0ijyeltcmbbbIYqguJKrTY8+IcOhgbB0fHopHjN717dnceUvP7p5IMVTRdARHkMZFyPWcz1b1neZDMDzcur752uXuqhMpFPtObe7L1TmTMMvE9ZYMB9n6xVzvUF5z3Sq41u9JQ2X9A2QGyPai7uatvzEg0AEXITyz5ONTPYo8QgZbFMqrIAibkBfjdbVpXjGzlyS1LsDRRhsStZMlz0cZwe8qeS21k+l5i+HlsrDpwHZDvXHUppngIIvdpx1shU7WKFRp1y9sm1Kb0L2+PHTrKw41Gu8/+s/+dlOZR8tR0BOSsB6BHxFh7dU1NfsrBr8S+KjEBMG2bKjFKbhxOrsxn7Yy30Tolss9fG8vY9sFZcYHcflOL3nvShwWML8PKkPmjH0BEIF3EZUVOsqpNJMcDu1BlLK9BEfBoJrcfdd+0d1wrt4muUUWJfWlWowZb50hL+ihUrgk8znS5Xo4ffQGDWbe76IYEJs8/H4HD0JiItZCZGwAnp0YkFEiIfhytldj+ctgrTLo5l3BKXUp1OU7PgvutR0ggGzDR0OC0ijnV6EN8ice36lxU5GMyV2CZtyiUTv4sJ59ZJUlcwsRB0W/nJMSRujpb605XVxuWlGVhOs7iFthHuuxVkN1rRptHH3K8Af+Kgr+B1frx433f5UKxgSm9tLVIM/Nrdzl/gbnZ/j9rnIaqgXh4KUhH0/aq6ZlfUep2bt43TITQBBqJI6U+TL/zebneCrbWafyyhxTBKRMUNWMSvO7GvVYNyoTusVozVid2fw4nGvADd1JN6A3+nkGBFnpZwSbSI6SWrZtE/+WMJYIEJ2xqxtdbC+RHLJWr9Znbs0aD9IPlQURptqSJDw0XZTRca16FR3RZtqz1a2L8cVSuu4US5ceK9YCPbihGXV5LQPIFlzR98E9bETopL82CMTjYo035PCj7mHjgUaBmqq613PqGvik5G+SfkLvilPeaWpuf4/EJSAnfAzmV73zuqLGW/N5Q2ojl+3wHA5aQlnyeeWyKXn7zBqzknP58cXxU1E7rjODv5vYuB66pXWcYvxhMt3mIC4+WI7Nb1h7r8x4qHcPZnjb84yeaZacLYyhdlkieCWZW071FE0q9Jin/19tgH2sqpAB6ZtO+z9PxXFjBUSqQovMURoHukS/uw8g0nKCNXH8W2IXOcprw58d9+JEgu9pfW/GV6E9JzkGec+zwhQa6ejQ65qJaGFGPp13JuK8gGDrK6c1"

// Generated with: ssh-keygen -t ed25519
const testEd25519Key = "AAAAC3NzaC1lZDI1NTE5AAAAIICdCRULyoDiAJmMTWTdymnKwZ1iCDk94i0Of8l45rAW"

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func TestParseSearcherKeyValid(t *testing.T) {
	want := "ssh-mldsa44-ed25519 " + testPQKey
	for _, in := range []string{
		want,
		want + "\n",
		want + " searcher@laptop",
		"  " + want + "  comment with spaces\n",
	} {
		got, err := parseSearcherKey(in)
		if err != nil {
			t.Fatalf("parseSearcherKey(%q): %v", in[:40], err)
		}
		if got != want {
			t.Fatalf("got %q, want canonical line", got)
		}
	}
}

func TestParseSearcherKeyRejects(t *testing.T) {
	blob, _ := base64.StdEncoding.DecodeString(testPQKey)
	pk := blob[4+len(searcherKeyType)+4:]

	short := base64.StdEncoding.EncodeToString(append(sshString([]byte(searcherKeyType)), sshString(pk[:len(pk)-1])...))
	trailing := base64.StdEncoding.EncodeToString(append(append([]byte{}, blob...), 0))
	wrongInner := base64.StdEncoding.EncodeToString(append(sshString([]byte("ssh-ed25519")), sshString(pk)...))
	badLen := base64.StdEncoding.EncodeToString(append(sshString([]byte(searcherKeyType)), 0xff, 0xff, 0xff, 0xff))

	cases := map[string]string{
		"empty":                 "",
		"bare base64 (old)":     testEd25519Key,
		"ed25519 key":           "ssh-ed25519 " + testEd25519Key,
		"ed25519 blob, pq type": "ssh-mldsa44-ed25519 " + testEd25519Key,
		"bare pq base64":        testPQKey,
		"rsa type":              "ssh-rsa " + testPQKey,
		"key too short":         "ssh-mldsa44-ed25519 " + short,
		"trailing data":         "ssh-mldsa44-ed25519 " + trailing,
		"inner type mismatch":   "ssh-mldsa44-ed25519 " + wrongInner,
		"length overflow":       "ssh-mldsa44-ed25519 " + badLen,
		"not base64":            "ssh-mldsa44-ed25519 !!!!",
		"two lines":             "ssh-mldsa44-ed25519 " + testPQKey + "\nssh-mldsa44-ed25519 " + testPQKey,
		"options prefix":        "command=\"sh\" ssh-mldsa44-ed25519 " + testPQKey,
	}
	for name, in := range cases {
		if got, err := parseSearcherKey(in); err == nil {
			t.Errorf("%s: accepted, got %q", name, got)
		}
	}
}
