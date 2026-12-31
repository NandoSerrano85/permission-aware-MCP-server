package checkpoints

import (
	"crypto/ed25519"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// The key of the recorded checkpoints, which signs nothing else: the bytes 0 to 31.
func testKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func public(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

func TestCheckpointsAreThePythonServers(t *testing.T) {
	data, err := os.ReadFile("../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Export struct {
			Checkpoints []struct {
				Log  string
				Seq  int
				Head string
				Now  float64
				File string
			}
		} `json:"audit_export"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil || len(recorded.Export.Checkpoints) < 3 {
		t.Fatal(err, "or too few are recorded")
	}
	for _, c := range recorded.Export.Checkpoints {
		made, err := Sign(testKey(), c.Log, domain.AuditHead{Seq: c.Seq, EntryHash: c.Head}, c.Now)
		if err != nil || made.JSON() != c.File {
			t.Errorf("%v\n%s\nPython:\n%s", err, made.JSON(), c.File)
		}
		read, err := Parse([]byte(c.File))
		if err != nil || read != made || !read.SignedBy(public(testKey())) {
			t.Errorf("read back as %+v, %v", read, err)
		}
	}
}

func TestAnyChangeToACheckpointIsCaught(t *testing.T) {
	whole, err := Sign(testKey(), "prod", domain.AuditHead{Seq: 7, EntryHash: strings.Repeat("ab", 32)}, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if !whole.SignedBy(public(testKey())) {
		t.Fatal("it does not verify unchanged")
	}
	for name, change := range map[string]func(*Checkpoint){
		"log": func(c *Checkpoint) { c.Log = "test" }, "seq": func(c *Checkpoint) { c.Seq-- },
		"head": func(c *Checkpoint) { c.Head = domain.Genesis }, "time": func(c *Checkpoint) { c.MadeAt = "2020-01-01T00:00:00Z" },
		"key": func(c *Checkpoint) { c.Key = strings.Repeat("0", 16) }, "signature": func(c *Checkpoint) { c.Signature = "AAAA" },
		"no signature": func(c *Checkpoint) { c.Signature = "" },
		"signature respelt": func(c *Checkpoint) {
			// Its last character has four bits that no byte takes: this one differs in them alone.
			at := len(c.Signature) - 3
			const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			c.Signature = c.Signature[:at] + string(digits[strings.IndexByte(digits, c.Signature[at])^1]) + "=="
		},
		"signature split": func(c *Checkpoint) { c.Signature = c.Signature[:8] + "\r\n" + c.Signature[8:] },
	} {
		changed := whole
		change(&changed)
		if changed.SignedBy(public(testKey())) {
			t.Errorf("%s: a changed one verifies", name)
		}
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	renamed := whole
	renamed.Key = KeyID(other) // the name of a key is no proof of it
	if whole.SignedBy(other) || renamed.SignedBy(other) {
		t.Error("another key's verifies")
	}
	misnamed := whole
	misnamed.Key = KeyID(other)
	misnamed.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(testKey(), misnamed.signedBytes()))
	if misnamed.SignedBy(public(testKey())) {
		t.Error("one that names a key it was not signed with verifies")
	}
}

func TestANewFileIsNeverWrittenOverAnother(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	if err := WriteNew(file, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(file, []byte("second"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Error(err)
	}
	if text, err := os.ReadFile(file); err != nil || string(text) != "first" {
		t.Errorf("%s %v", text, err)
	}
}

func TestAFileThatCannotBeWrittenWholeIsNotLeftBehind(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	full := errors.New("no space left")
	err := writeNew(file, 0o600, func(to io.Writer) error {
		_, _ = to.Write([]byte("hal"))
		return full
	})
	if !errors.Is(err, full) {
		t.Error(err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("half a file is there: %v", err)
	}
}

func TestAPathIsNamedByItsLastPart(t *testing.T) {
	for path, want := range map[string]string{"a/b.json": "b.json", "b.json": "b.json", "d/.": "d", "d/": "d", "d//./": "d", "/": "",
		".": "", "": "", "./": "", "..": "..", "d/..": "..", "/d": "d", "a\x1b[2Jb\n": `a\x1b[2Jb\n`} {
		if got := FileName(path); got != want {
			t.Errorf("%q: %q, not %q", path, got, want)
		}
	}
}

func block(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func locked(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der, Headers: map[string]string{"DEK-Info": "AES-128-CBC,00"}}))
}

func TestACheckpointFileIsReadNoFurtherThanItCanBeLong(t *testing.T) {
	made, err := Sign(testKey(), "prod", domain.AuditHead{EntryHash: domain.Genesis}, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "cp.json")
	for size, fits := range map[int]bool{longest: true, longest + 1: false} {
		if err := os.WriteFile(file, []byte(made.JSON()+strings.Repeat(" ", size-len(made.JSON()))), 0o600); err != nil {
			t.Fatal(err)
		}
		read, err := ReadFile(file)
		if fits && (err != nil || read != made) || !fits && (err == nil || err.Error() != "it is longer than a checkpoint") {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
	if _, err := ReadFile("/dev/zero"); err == nil { // which has no end
		t.Error("read")
	}
	if _, err := ReadFile(file + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

func TestAKeyFileIsReadForWhatItHolds(t *testing.T) {
	folder := t.TempDir()
	at := func(name string) string { return filepath.Join(folder, name) }
	if _, err := WriteKeyPair(at("a.pem"), at("a.pub")); err != nil {
		t.Fatal(err)
	}
	text := func(name string) string {
		data, err := os.ReadFile(at(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	private, public := text("a.pem"), text("a.pub")
	inside, _ := pem.Decode([]byte(private))
	marshal := func(value any) []byte {
		der, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	// Kinds that Go's library does not read: a secp256k1 key and an Ed448 one.
	curve := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1},
		Parameters: asn1.RawValue{FullBytes: marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 10})}}
	ed448 := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 113}}
	secret := func(a pkix.AlgorithmIdentifier) string {
		return block("PRIVATE KEY", marshal(struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}{0, a, []byte("x")}))
	}
	open := func(a pkix.AlgorithmIdentifier) string {
		return block("PUBLIC KEY", marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}{a, asn1.BitString{Bytes: []byte("x"), BitLength: 8}}))
	}
	const notPEM, other, notPublic, otherPublic = "is not an unencrypted PEM private key", "must be an Ed25519 key",
		"k is not a PEM public key", "k is not an Ed25519 public key"
	for name, c := range map[string]struct{ text, private, public string }{
		"private":              {private, "", notPublic},
		"public":               {public, notPEM, ""},
		"both":                 {private + public, "", ""},
		"the other way round":  {public + private, "", ""},
		"with words before":    {"For the hourly job.\n" + private, "", notPublic},
		"a byte order mark":    {"\ufeff" + public, notPEM, ""},
		"bytes after the key":  {block("PRIVATE KEY", append(inside.Bytes, 0)), notPEM, notPublic},
		"secp256k1":            {secret(curve), other, notPublic},
		"Ed448":                {secret(ed448), other, notPublic},
		"secp256k1, public":    {open(curve), notPEM, otherPublic},
		"Ed448, public":        {open(ed448), notPEM, otherPublic},
		"a curve's own form":   {block("EC PRIVATE KEY", marshal([]int{1})), other, notPublic},
		"locked":               {block("ENCRYPTED PRIVATE KEY", marshal([]int{1})), notPEM, notPublic},
		"a locked one first":   {block("ENCRYPTED PRIVATE KEY", marshal([]int{1})) + private, notPEM, notPublic},
		"locked, the old way":  {locked(marshal([]int{1})), notPEM, notPublic},
		"far into its file":    {strings.Repeat("\n", longest) + private, notPEM, notPublic},
		"a certificate":        {block("CERTIFICATE", marshal([]int{1})), notPEM, notPublic},
		"not ASN.1":            {block("PRIVATE KEY", []byte("x")) + block("PUBLIC KEY", []byte("x")), notPEM, notPublic},
		"nothing":              {"", notPEM, notPublic},
		"an Ed25519 key, half": {block("PUBLIC KEY", marshal([]any{pkix.AlgorithmIdentifier{Algorithm: ed25519ID}})), notPEM, notPublic},
	} {
		if err := os.WriteFile(at("k"), []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := PrivateKey(at("k"))
		if c.private == "" && err != nil || c.private != "" && (err == nil || !strings.Contains(err.Error(), c.private)) {
			t.Errorf("%s: as a private key: %v", name, err)
		}
		_, err = PublicKey(at("k"))
		if c.public == "" && err != nil || c.public != "" && (err == nil || err.Error() != c.public) {
			t.Errorf("%s: as a public key: %v", name, err)
		}
	}
}

func TestAPublicKeyMayComeThroughAPipe(t *testing.T) {
	folder := t.TempDir()
	private, public, pipe := filepath.Join(folder, "a.pem"), filepath.Join(folder, "a.pub"), filepath.Join(folder, "pipe")
	id, err := WriteKeyPair(private, public)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	send := func(name string) {
		data, _ := os.ReadFile(name)
		_ = os.WriteFile(pipe, data, 0o600)
	}
	go send(public)
	if key, err := PublicKey(pipe); err != nil || KeyID(key) != id {
		t.Error(err)
	}
	// Nobody writes to it now, and nobody is waited for.
	if _, err := PrivateKey(pipe); err == nil || !strings.Contains(err.Error(), "must be a file") {
		t.Error(err)
	}
}

func FuzzACheckpointIsReadAsItIsWritten(f *testing.F) {
	made, err := Sign(testKey(), "prod", domain.AuditHead{Seq: 7, EntryHash: strings.Repeat("ab", 32)}, 1_000)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(made.JSON())
	f.Add(strings.Replace(made.JSON(), "prod", `\u00e9\ud83d\ude00`, 1))
	f.Add("[]")
	f.Fuzz(func(t *testing.T, text string) {
		read, err := Parse([]byte(text))
		if err != nil {
			return
		}
		if again, err := Parse([]byte(read.JSON())); err != nil || again != read {
			t.Fatalf("%q is read as %+v and then as %+v, %v", text, read, again, err)
		}
		if read != made && read.SignedBy(public(testKey())) {
			t.Fatalf("%q verifies", text)
		}
	})
}

func TestACheckpointIsHeldAgainstTheLog(t *testing.T) {
	entries := []domain.AuditEntry{{Seq: 1, EntryHash: "one"}, {Seq: 2, EntryHash: "two"}, {Seq: 3, EntryHash: "three"}}
	for _, c := range []struct {
		seq     int
		head    string
		entries []domain.AuditEntry
		why     string
	}{
		{0, domain.Genesis, nil, ""}, {0, domain.Genesis, entries, ""}, {0, "one", entries, "it signs an empty log"},
		{2, "two", entries, ""}, {3, "three", entries, ""}, {2, "three", entries, "entry 2 is not the one it signed"},
		{3, "three", entries[:2], "the log ends at entry 2, before entry 3"}, {1, "one", nil, "the log ends at entry 0, before entry 1"},
		{1, "two", entries[1:], "entry 1 is not the one it signed"},
	} {
		if why := (Checkpoint{Seq: c.seq, Head: c.head}).AgainstLog(c.entries); (why == "") != (c.why == "") || !strings.HasPrefix(why, c.why) {
			t.Errorf("%d %s of %d: %q, not %q", c.seq, c.head, len(c.entries), why, c.why)
		}
	}
}

func TestTextThatIsNoCheckpointIsRefused(t *testing.T) {
	made, err := Sign(testKey(), "prod", domain.AuditHead{EntryHash: domain.Genesis}, 0)
	if err != nil {
		t.Fatal(err)
	}
	text := made.JSON()
	for name, c := range map[string]struct{ text, says string }{
		"nothing": {"", "not JSON"}, "two": {text + text, "not JSON"}, "a list": {"[]", "exactly these fields"},
		"half a character": {strings.Replace(text, "prod", `\ud800`, 1), "not JSON"},
		"not UTF-8":        {strings.Replace(text, "prod", "\xff", 1), "not JSON"},
		"a name twice":     {strings.Replace(text, "{", `{"head": "x",`, 1), "it names a field twice"},
		"one more":         {strings.Replace(text, "{", `{"more": 1,`, 1), "exactly these fields"},
		"another name":     {strings.Replace(text, `"log"`, `"lag"`, 1), "exactly these fields"},
		"another format":   {strings.Replace(text, "checkpoint/1", "checkpoint/2", 1), "its format is not"},
		"below zero":       {strings.Replace(text, `"seq": 0`, `"seq": -1`, 1), "seq must be"},
		"a point":          {strings.Replace(text, `"seq": 0`, `"seq": 0.0`, 1), "seq must be"},
		"too long":         {strings.Replace(text, `"seq": 0`, `"seq": 99999999999999999999`, 1), "seq must be"},
		"a number":         {strings.Replace(text, `"log": "prod"`, `"log": 1`, 1), "seq must be"},
	} {
		if _, err := Parse([]byte(c.text)); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, log := range []string{"", "a\nb", "a\u202eb", "\xff"} {
		if _, err := Sign(testKey(), log, domain.AuditHead{}, 0); err == nil {
			t.Errorf("a log called %q was signed", log)
		}
	}
}

func TestAKeyPairIsWrittenOnceAndForItsOwner(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))
	folder := t.TempDir()
	at := func(name string) string { return filepath.Join(folder, name) }
	id, err := WriteKeyPair(at("a.pem"), at("a.pub"))
	if err != nil {
		t.Fatal(err)
	}
	private, err := PrivateKey(at("a.pem"))
	if err != nil {
		t.Fatal(err)
	}
	open, err := PublicKey(at("a.pub"))
	if err != nil || KeyID(open) != id || !open.Equal(private.Public()) {
		t.Fatal(err, "or they are not a pair")
	}
	if info, err := os.Stat(at("a.pem")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	if info, err := os.Stat(at("a.pub")); err != nil || info.Mode().Perm() != 0o644 { // which others are to read
		t.Errorf("%v %v", info.Mode(), err)
	}
	if err := errors.Join(os.Symlink(at("nowhere"), at("link")), os.Mkdir(at("d"), 0o700)); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"a.pem", "b.pub", "a.pem exists"}, {"b.pem", "a.pub", "a.pub exists"}, {"link", "b.pub", "link exists"},
		{"b.pem", "b.pem", "need a file each"}, {"b.pem", "d/../b.pem", "need a file each"}, {"b.pem", "x/../b.pem", "b.pem cannot be written"}, {"no/b.pem", "b.pub", "b.pem cannot be written"},
		{"b.pem", "no/b.pub", "b.pub cannot be written"}} {
		if _, err := WriteKeyPair(folder+"/"+c[0], folder+"/"+c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%v: %v", c, err)
		}
	}
	left, err := os.ReadDir(folder)
	if err != nil || len(left) != 4 {
		t.Errorf("it left %v", left)
	}
	// Where "away" is a link to another folder, "away/../k" is not "k".
	other := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(other, "in"), 0o700), os.Symlink(filepath.Join(other, "in"), at("away"))); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKeyPair(folder+"/away/../k", folder+"/k"); err != nil {
		t.Error(err)
	}
	if _, err := PrivateKey(filepath.Join(other, "k")); err != nil {
		t.Error(err)
	}
	again, err := PrivateKey(at("a.pem"))
	if err != nil || !again.Equal(private) {
		t.Error("the first key is not what it was")
	}
}

func TestASigningKeyOthersCanReadIsRefused(t *testing.T) {
	folder := t.TempDir()
	file := filepath.Join(folder, "a.pem")
	if _, err := WriteKeyPair(file, filepath.Join(folder, "a.pub")); err != nil {
		t.Fatal(err)
	}
	for mode, fits := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: false, 0o604: false, 0o620: false, 0o601: false} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := PrivateKey(file); (err == nil) != fits || (err != nil && !strings.Contains(err.Error(), "chmod 600")) {
			t.Errorf("%o: %v", mode, err)
		}
	}
	for _, path := range []string{"", folder, filepath.Join(folder, "gone")} {
		if _, err := PrivateKey(path); err == nil || !strings.Contains(err.Error(), KeySetting) || strings.Contains(err.Error(), folder) {
			t.Errorf("%q: %v", path, err)
		}
	}
}
