package checkpoints

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
		"no signature":    func(c *Checkpoint) { c.Signature = "" },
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
	if err := os.Symlink(at("nowhere"), at("link")); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"a.pem", "b.pub", "a.pem exists"}, {"b.pem", "a.pub", "a.pub exists"}, {"link", "b.pub", "link exists"},
		{"b.pem", "b.pem", "need a file each"}, {"b.pem", "x/../b.pem", "need a file each"}, {"no/b.pem", "b.pub", "b.pem cannot be written"},
		{"b.pem", "no/b.pub", "b.pub cannot be written"}} {
		if _, err := WriteKeyPair(folder+"/"+c[0], folder+"/"+c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%v: %v", c, err)
		}
	}
	left, err := os.ReadDir(folder)
	if err != nil || len(left) != 3 {
		t.Errorf("it left %v", left)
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
