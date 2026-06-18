package notify

import "testing"

func TestParseSMTP(t *testing.T) {
	host, port, user, pass, from, to, err := parseSMTP("smtp://alice:secret@mail.example.com:2525/?from=ebs@example.com&to=ops@example.com")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if host != "mail.example.com" || port != "2525" || user != "alice" || pass != "secret" || from != "ebs@example.com" || to != "ops@example.com" {
		t.Errorf("bad parse: host=%q port=%q user=%q from=%q to=%q", host, port, user, from, to)
	}

	// default port + from falls back to user
	_, port, _, _, from, _, err = parseSMTP("smtp://me@host.tld/?to=x@y.tld")
	if err != nil || port != "587" || from != "me" {
		t.Errorf("defaults wrong: port=%q from=%q err=%v", port, from, err)
	}

	if _, _, _, _, _, _, err := parseSMTP("smtp://host.tld/"); err == nil {
		t.Error("expected error when ?to= is missing")
	}
}

func TestSendUnsupportedType(t *testing.T) {
	// allowPrivate=true skips the egress guard so we reach the type switch and
	// test the unsupported-type path specifically.
	if err := Send("carrier-pigeon", "https://example.com/x", true, "s", "b"); err == nil {
		t.Error("expected error for unsupported type")
	}
}
