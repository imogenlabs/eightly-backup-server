package chunkfmt

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testSealKey() SealKey {
	var k SealKey
	for i := range k {
		k[i] = byte(i*13 + 5)
	}
	return k
}

func testSealSalt() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = byte(0xa0 + i)
	}
	return s
}

func TestSealLayoutNames(t *testing.T) {
	if PathFormatSealed != 3 {
		t.Fatalf("PathFormatSealed = %d, want 3", PathFormatSealed)
	}
	if SealHeaderFile != "seal.blob" {
		t.Fatalf("SealHeaderFile = %q", SealHeaderFile)
	}
	if SealIndexFile != `seal\pieces.didx` {
		t.Fatalf("SealIndexFile = %q", SealIndexFile)
	}
	if MaxSealedPiecePlaintext != 4<<20-64<<10 {
		t.Fatalf("MaxSealedPiecePlaintext = %d", MaxSealedPiecePlaintext)
	}

	if got := SealArchivePartName(1); got != "seal-archive-0001.blob" {
		t.Fatalf("SealArchivePartName(1) = %q", got)
	}
	if got := SealArchivePartName(1000); got != "seal-archive-1000.blob" {
		t.Fatalf("SealArchivePartName(1000) = %q", got)
	}
	if got := SealArchivePartName(1001); got != "seal-archive-1001.blob" {
		t.Fatalf("SealArchivePartName(1001) = %q", got)
	}
	if got := SealArchivePartName(10000); got != "seal-archive-10000.blob" {
		t.Fatalf("SealArchivePartName(10000) = %q", got)
	}

	for _, i := range []int{1, 2, 42, 999, 1000, 1001, 10000} {
		name := SealArchivePartName(i)
		got, ok := SealArchivePartIndex(name)
		if !ok || got != i {
			t.Errorf("SealArchivePartIndex(%q) = (%d, %v), want (%d, true)", name, got, ok, i)
		}
		if !IsSealedLayoutName(name) {
			t.Errorf("IsSealedLayoutName(%q) = false, want true", name)
		}
	}

	for _, bad := range []string{
		"",
		"seal-archive-0000.blob",
		"seal-archive-1.blob",
		"seal-archive-00001.blob",
		"seal-archive--001.blob",
		"seal-archive-+001.blob",
		"seal-archive-abcd.blob",
		"seal-archive-0001.didx",
		"ebs-meta-0001.blob",
		"seal.blob",
		`seal\pieces.didx`,
	} {
		if n, ok := SealArchivePartIndex(bad); ok {
			t.Errorf("SealArchivePartIndex(%q) = (%d, true), want false", bad, n)
		}
	}

	for _, yes := range []string{"seal.blob", `seal\pieces.didx`, "seal-archive-0001.blob", "seal-archive-1000.blob", "seal-archive-1001.blob", "seal-archive-10000.blob"} {
		if !IsSealedLayoutName(yes) {
			t.Errorf("IsSealedLayoutName(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{
		"index.json",
		"ebs-meta-0001.blob",
		"docs__a.txt.didx",
		"seal.didx",
		"seal.blob.txt",
		"seal.blob.txt.didx",
		"seal-archive-anything",
		"seal-archive-notes.txt.didx",
		"seal-archive-0000.blob",
		"seal-archive-00001.blob",
		"seal-archive-0001.didx",
		"seal-archive-0001.blob.didx",
		"seal-archive-1.blob",
		"seal-archive-abcd.blob",
	} {
		if IsSealedLayoutName(no) {
			t.Errorf("IsSealedLayoutName(%q) = true, want false", no)
		}
	}
}

func TestDeriveSealKeyAndSubkeys(t *testing.T) {
	salt, err := NewSealSalt()
	if err != nil {
		t.Fatalf("NewSealSalt: %v", err)
	}
	salt2, err := NewSealSalt()
	if err != nil {
		t.Fatalf("NewSealSalt second: %v", err)
	}
	if salt == salt2 {
		t.Fatal("two random salts collided")
	}

	// Fixed vector computed directly with crypto/pbkdf2 via unexported test hook.
	fixedSalt := testSealSalt()
	const pw = "correct-horse-battery-staple"
	wantRaw, err := pbkdf2.Key(sha256.New, pw, fixedSalt[:], 1000, 32)
	if err != nil {
		t.Fatalf("pbkdf2.Key: %v", err)
	}
	gotRaw, err := deriveSealKeyRaw(pw, fixedSalt[:], 1000)
	if err != nil {
		t.Fatalf("deriveSealKeyRaw: %v", err)
	}
	if !bytes.Equal(gotRaw[:], wantRaw) {
		t.Fatalf("deriveSealKeyRaw mismatch: got %x want %x", gotRaw, wantRaw)
	}

	// Exported DeriveSealKey enforces bounds and refuses empty password / bad salt.
	if _, err := DeriveSealKey("", fixedSalt[:], 600_000); err == nil {
		t.Error("expected error for empty password")
	}
	if _, err := DeriveSealKey(pw, fixedSalt[:31], 600_000); err == nil {
		t.Error("expected error for short salt")
	}
	if _, err := DeriveSealKey(pw, append(fixedSalt[:], 0), 600_000); err == nil {
		t.Error("expected error for long salt")
	}
	if _, err := DeriveSealKey(pw, fixedSalt[:], 599_999); err == nil {
		t.Error("expected error for iterations below 600,000")
	}
	if _, err := DeriveSealKey(pw, fixedSalt[:], 10_000_001); err == nil {
		t.Error("expected error for iterations above 10,000,000")
	}

	// Valid exported derivation at minimum iterations (no Unicode normalization).
	k1, err := DeriveSealKey("caf\u00e9-password-123", fixedSalt[:], 600_000)
	if err != nil {
		t.Fatalf("DeriveSealKey NFC: %v", err)
	}
	k2, err := DeriveSealKey("cafe\u0301-password-123", fixedSalt[:], 600_000)
	if err != nil {
		t.Fatalf("DeriveSealKey NFD: %v", err)
	}
	if k1 == k2 {
		t.Fatal("password derivation unexpectedly normalized Unicode")
	}

	// Fingerprint and CheckKeyPair are deterministic and distinct per key.
	fp1 := k1.Fingerprint()
	if len(fp1) != 64 || fp1 != k1.Fingerprint() {
		t.Fatalf("unexpected fingerprint: %q", fp1)
	}
	if fp1 == k2.Fingerprint() {
		t.Fatal("different keys produced identical fingerprints")
	}
	pub1, priv1 := k1.CheckKeyPair()
	pub2, _ := k2.CheckKeyPair()
	if len(pub1) != 32 || len(priv1) != 64 {
		t.Fatalf("unexpected check key sizes: pub=%d priv=%d", len(pub1), len(priv1))
	}
	if bytes.Equal(pub1, pub2) {
		t.Fatal("different keys produced identical check public keys")
	}
}

func TestSealPieceRoundTripAndGolden(t *testing.T) {
	k := testSealKey()
	otherKey := k
	otherKey[0] ^= 0xff

	incompressible := make([]byte, 128<<10)
	if _, err := rand.Read(incompressible); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"small", []byte("hello sealed world")},
		{"incompressible", incompressible},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, sealed, err := SealPiece(k, tc.data)
			if err != nil {
				t.Fatalf("SealPiece: %v", err)
			}
			got, err := OpenPiece(k, id, sealed)
			if err != nil {
				t.Fatalf("OpenPiece: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("round trip mismatch: got %d bytes want %d", len(got), len(tc.data))
			}

			// Deterministic dedup under same key; different under different key.
			id2, sealed2, err := SealPiece(k, tc.data)
			if err != nil {
				t.Fatalf("SealPiece repeat: %v", err)
			}
			if id2 != id || !bytes.Equal(sealed2, sealed) {
				t.Fatal("same key and input did not produce identical id and sealed bytes")
			}
			idOther, _, err := SealPiece(otherKey, tc.data)
			if err != nil {
				t.Fatalf("SealPiece otherKey: %v", err)
			}
			if idOther == id {
				t.Fatal("different key produced identical piece id")
			}
		})
	}

	// Golden vector: fixed key + fixed input must always produce the exact pinned id and sealed bytes.
	var goldenKey SealKey
	for i := range goldenKey {
		goldenKey[i] = byte(i)
	}
	goldenInput := []byte("Eight.ly sealed piece golden test vector v1")
	id, sealed, err := SealPiece(goldenKey, goldenInput)
	if err != nil {
		t.Fatalf("golden SealPiece: %v", err)
	}
	// Pin exact golden values so any drift in framing, nonce, AAD, or zstd options fails immediately.
	const (
		wantGoldenID     = "8696b309ad5cd05574ab7772004072c286496dbc926a546361ba384e2d4be89a"
		wantGoldenSealed = "3570006f31a8ef55dcf0f0bdaed810a6c24fdeba173d115ad10e5595f2ba25fe5e43a199b8c39160c9c78e517f2b8a639d5487d84832b2367cff0a9ac34ff750c0d903469fc2a608dafb5c460b6aff94cebfe28a"
	)
	if id != wantGoldenID {
		t.Errorf("golden id changed: got %s want %s", id, wantGoldenID)
	}
	if hex.EncodeToString(sealed) != wantGoldenSealed {
		t.Errorf("golden sealed changed: got %x want %s", sealed, wantGoldenSealed)
	}
}

func TestSealPieceMaxRandomFitsIn4MiB(t *testing.T) {
	k := testSealKey()
	buf := make([]byte, 4<<20)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	piece := buf[:MaxSealedPiecePlaintext]
	id, sealed, err := SealPiece(k, piece)
	if err != nil {
		t.Fatalf("SealPiece(MaxSealedPiecePlaintext): %v", err)
	}
	if len(sealed) > 4<<20 {
		t.Fatalf("sealed size %d exceeds 4 MiB (%d)", len(sealed), 4<<20)
	}
	got, err := OpenPiece(k, id, sealed)
	if err != nil {
		t.Fatalf("OpenPiece: %v", err)
	}
	if !bytes.Equal(got, piece) {
		t.Fatal("max-size random piece round trip mismatch")
	}
}

func TestSealPieceRefusals(t *testing.T) {
	k := testSealKey()
	otherKey := k
	otherKey[31] ^= 0x01

	// Oversize plaintext refused by SealPiece.
	oversize := make([]byte, MaxSealedPiecePlaintext+1)
	if _, _, err := SealPiece(k, oversize); err == nil {
		t.Error("SealPiece accepted plaintext over MaxSealedPiecePlaintext")
	}

	id, sealed, err := SealPiece(k, []byte("sensitive content"))
	if err != nil {
		t.Fatalf("SealPiece: %v", err)
	}

	// Flipped bit in sealed body (both with original id and recomputed id).
	flipped := append([]byte(nil), sealed...)
	flipped[len(flipped)-1] ^= 0x01
	if _, err := OpenPiece(k, id, flipped); err == nil {
		t.Error("OpenPiece accepted flipped bit under original id")
	}
	fh := sha256.Sum256(flipped)
	if _, err := OpenPiece(k, hex.EncodeToString(fh[:]), flipped); err == nil {
		t.Error("OpenPiece accepted flipped bit even with recomputed id (GCM check)")
	}

	// Wrong key.
	if _, err := OpenPiece(otherKey, id, sealed); err == nil {
		t.Error("OpenPiece accepted wrong key")
	}

	// Wrong id.
	badID := strings.Repeat("0", 64)
	if _, err := OpenPiece(k, badID, sealed); err == nil {
		t.Error("OpenPiece accepted wrong id")
	}

	// Shorter than 28 bytes.
	short := make([]byte, 27)
	sh := sha256.Sum256(short)
	if _, err := OpenPiece(k, hex.EncodeToString(sh[:]), short); err == nil {
		t.Error("OpenPiece accepted body shorter than 28 bytes")
	}

	// Longer than 4 MiB.
	huge := make([]byte, 4<<20+1)
	hh := sha256.Sum256(huge)
	if _, err := OpenPiece(k, hex.EncodeToString(hh[:]), huge); err == nil {
		t.Error("OpenPiece accepted body over 4 MiB")
	}

	// Decompression bomb: valid sealed piece whose compressed payload inflates past MaxSealedPiecePlaintext.
	bombPlain := make([]byte, MaxSealedPiecePlaintext+64<<10)
	bombID, bombSealed, err := sealPieceUncheckedForTest(k, bombPlain)
	if err != nil {
		t.Fatalf("sealPieceUncheckedForTest: %v", err)
	}
	if _, err := OpenPiece(k, bombID, bombSealed); err == nil {
		t.Error("OpenPiece accepted payload that decompresses past MaxSealedPiecePlaintext")
	}
}

func TestParseSealHeaderLimits(t *testing.T) {
	k := testSealKey()
	salt := testSealSalt()
	archSalt := testSealSalt()
	archSalt[0] ^= 1
	pub, _ := k.CheckKeyPair()

	valid := SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           salt[:],
		ArchiveSalt:    archSalt[:],
		CheckPublicKey: pub,
		ArchiveParts:   1,
	}
	validBytes, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSealHeader(validBytes)
	if err != nil {
		t.Fatalf("ParseSealHeader(valid): %v", err)
	}
	if got.Format != valid.Format || got.Iterations != 600_000 || got.ArchiveParts != 1 {
		t.Fatalf("unexpected header: %+v", got)
	}

	badCase := func(name string, mutate func(*SealHeader)) {
		t.Run(name, func(t *testing.T) {
			h := valid
			mutate(&h)
			b, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseSealHeader(b); err == nil {
				t.Errorf("ParseSealHeader accepted %s", name)
			}
		})
	}
	badCase("unknown format", func(h *SealHeader) { h.Format = "ebs-sealed-v2" })
	badCase("unknown kdf", func(h *SealHeader) { h.KDF = "scrypt" })
	badCase("iterations too low", func(h *SealHeader) { h.Iterations = 599_999 })
	badCase("iterations too high", func(h *SealHeader) { h.Iterations = 10_000_001 })
	badCase("short salt", func(h *SealHeader) { h.Salt = salt[:31] })
	badCase("short archive_salt", func(h *SealHeader) { h.ArchiveSalt = archSalt[:31] })
	badCase("short check_public_key", func(h *SealHeader) { h.CheckPublicKey = pub[:31] })
	badCase("archive_parts 0", func(h *SealHeader) { h.ArchiveParts = 0 })

	// Archive part counts above the old 1000 cap are now accepted.
	for _, parts := range []int{1001, 10000} {
		h := valid
		h.ArchiveParts = parts
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseSealHeader(b)
		if err != nil {
			t.Errorf("ParseSealHeader refused archive_parts=%d: %v", parts, err)
		} else if got.ArchiveParts != parts {
			t.Errorf("ParseSealHeader archive_parts = %d, want %d", got.ArchiveParts, parts)
		}
	}

	// Unknown JSON field.
	var m map[string]any
	if err := json.Unmarshal(validBytes, &m); err != nil {
		t.Fatal(err)
	}
	m["extra"] = "nope"
	withExtra, _ := json.Marshal(m)
	if _, err := ParseSealHeader(withExtra); err == nil {
		t.Error("ParseSealHeader accepted unknown field")
	}

	// Trailing garbage after valid JSON object.
	trailing := append(append([]byte(nil), validBytes...), []byte(" {}")...)
	if _, err := ParseSealHeader(trailing); err == nil {
		t.Error("ParseSealHeader accepted trailing JSON")
	}

	// Oversize (> 64 KiB).
	padded := append(bytes.Repeat([]byte(" "), 64<<10), validBytes...)
	if _, err := ParseSealHeader(padded); err == nil {
		t.Error("ParseSealHeader accepted header > 64 KiB")
	}
}

func TestSealRecoveryKeyAndDatastoreSeparation(t *testing.T) {
	k := testSealKey()
	text := FormatSealRecoveryKey(k)
	if !strings.HasPrefix(text, "Eight.ly Backup sealing recovery key\n") {
		t.Fatalf("unexpected first line: %q", text)
	}
	got, err := ParseSealRecoveryKey(text)
	if err != nil {
		t.Fatalf("ParseSealRecoveryKey: %v", err)
	}
	if got != k {
		t.Fatalf("round trip mismatch: got %x want %x", got, k)
	}

	// CRLF must also parse.
	crlf := strings.ReplaceAll(text, "\n", "\r\n")
	gotCRLF, err := ParseSealRecoveryKey(crlf)
	if err != nil || gotCRLF != k {
		t.Fatalf("CRLF parse failed: %v", err)
	}

	// Datastore ParseRecoveryKey MUST refuse a sealing recovery key.
	if _, err := ParseRecoveryKey(text); err == nil {
		t.Error("ParseRecoveryKey accepted a sealing recovery key")
	}

	// Sealing parser MUST refuse a datastore recovery key.
	var mk MasterKey
	copy(mk[:], k[:])
	dsText := FormatRecoveryKey("main", mk)
	if _, err := ParseSealRecoveryKey(dsText); err == nil {
		t.Error("ParseSealRecoveryKey accepted a datastore recovery key")
	}

	// Bare 64-hex string is still a datastore key and is refused as a sealing key.
	bare := hex.EncodeToString(k[:])
	if _, err := ParseRecoveryKey(bare); err != nil {
		t.Errorf("ParseRecoveryKey refused bare 64-hex: %v", err)
	}
	if _, err := ParseSealRecoveryKey(bare); err == nil {
		t.Error("ParseSealRecoveryKey accepted bare 64-hex without required first line")
	}
}

func TestSealedCheckReportProof(t *testing.T) {
	k := testSealKey()
	pub, _ := k.CheckKeyPair()
	otherKey := k
	otherKey[0] ^= 1
	otherPub, _ := otherKey.CheckKeyPair()

	in := SealedCheckReportInput{
		Datastore:      "main",
		BackupType:     "host",
		BackupID:       "laptop",
		BackupTime:     "2026-12-14T22:00:00Z",
		ManifestSHA256: strings.Repeat("a", 64),
		Outcome:        "passed",
		Sample:         false,
		FilesChecked:   1204,
		FilesTotal:     1204,
		ClaimedAt:      "2026-12-14T22:05:00Z",
		KeyUsed:        "password",
	}

	sig := SignSealedCheckReport(k, in)
	if !VerifySealedCheckReport(pub, in, sig) {
		t.Fatal("VerifySealedCheckReport returned false for valid signature")
	}

	// Wrong public key.
	if VerifySealedCheckReport(otherPub, in, sig) {
		t.Error("VerifySealedCheckReport accepted wrong public key")
	}
	// Bad public key length must not panic.
	if VerifySealedCheckReport([]byte("short"), in, sig) {
		t.Error("VerifySealedCheckReport accepted short public key")
	}
	// Truncated signature.
	if VerifySealedCheckReport(pub, in, sig[:len(sig)-1]) {
		t.Error("VerifySealedCheckReport accepted truncated signature")
	}

	// Changing any single field must fail verification.
	mutations := []struct {
		name string
		fn   func(*SealedCheckReportInput)
	}{
		{"Datastore", func(x *SealedCheckReportInput) { x.Datastore = "other" }},
		{"BackupType", func(x *SealedCheckReportInput) { x.BackupType = "vm" }},
		{"BackupID", func(x *SealedCheckReportInput) { x.BackupID = "server" }},
		{"BackupTime", func(x *SealedCheckReportInput) { x.BackupTime = "2026-12-14T22:00:01Z" }},
		{"ManifestSHA256", func(x *SealedCheckReportInput) { x.ManifestSHA256 = strings.Repeat("b", 64) }},
		{"Outcome", func(x *SealedCheckReportInput) { x.Outcome = "failed" }},
		{"Sample", func(x *SealedCheckReportInput) { x.Sample = true }},
		{"FilesChecked", func(x *SealedCheckReportInput) { x.FilesChecked = 1203 }},
		{"FilesTotal", func(x *SealedCheckReportInput) { x.FilesTotal = 1205 }},
		{"ClaimedAt", func(x *SealedCheckReportInput) { x.ClaimedAt = "2026-12-14T22:05:01Z" }},
		{"KeyUsed", func(x *SealedCheckReportInput) { x.KeyUsed = "recovery_key" }},
	}
	for _, m := range mutations {
		t.Run("change_"+m.name, func(t *testing.T) {
			bad := in
			m.fn(&bad)
			if VerifySealedCheckReport(pub, bad, sig) {
				t.Errorf("VerifySealedCheckReport accepted modified %s", m.name)
			}
		})
	}

	// Two field tuples that would concatenate identically with a plain separator must sign differently.
	a := in
	a.Datastore = "foo"
	a.BackupType = "bar"
	b := in
	b.Datastore = "foob"
	b.BackupType = "ar"
	if bytes.Equal(SignSealedCheckReport(k, a), SignSealedCheckReport(k, b)) {
		t.Error("ambiguous concatenation signed identically")
	}
	c := in
	c.Datastore = "foo\x00bar"
	c.BackupType = "baz"
	d := in
	d.Datastore = "foo"
	d.BackupType = "bar\x00baz"
	if bytes.Equal(SignSealedCheckReport(k, c), SignSealedCheckReport(k, d)) {
		t.Error("NUL-shifted fields signed identically")
	}
}
