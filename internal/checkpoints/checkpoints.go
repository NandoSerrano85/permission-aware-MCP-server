// Package checkpoints signs the audit log's newest entry, so that someone other than its
// operator can check the log.
//
// The hash chain shows an edit, but whoever runs the server could rewrite the whole chain.
// A checkpoint records the newest entry's number and hash, signed with an Ed25519 key. Once
// a copy is kept where the operator cannot change it, a rewritten or shortened log no
// longer matches it. Checkpoints are signed, not entries, so that a tool call never waits
// for a signature.
//
// The signed bytes are the checkpoint's fields as canonical JSON (sorted keys, no spaces),
// without the signature. The Python server makes and reads the same files.
package checkpoints

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const (
	format = "ticket-mcp-audit-checkpoint/1"
	// KeySetting names the file that holds the signing key.
	KeySetting = "TICKET_MCP_AUDIT_SIGNING_KEY"
)

// Error is a key or a checkpoint that cannot be used, with the reason in words.
type Error string

func (e Error) Error() string { return string(e) }

func unusable(words string, args ...any) error { return Error(fmt.Sprintf(words, args...)) }

// Checkpoint is the audit log's newest entry at one moment, signed.
type Checkpoint struct {
	Log       string
	Seq       int
	Head      string
	MadeAt    string
	Key       string // the short name of the key that signed it
	Signature string
}

func (c Checkpoint) signed() domain.Object {
	return domain.Object{{Key: "format", Value: format}, {Key: "head", Value: c.Head}, {Key: "key", Value: c.Key},
		{Key: "log", Value: c.Log}, {Key: "made_at", Value: c.MadeAt}, {Key: "seq", Value: c.Seq}}
}

func (c Checkpoint) signedBytes() []byte { return []byte(domain.Canonical.Encode(c.signed())) }

// JSON is the checkpoint as it is written to a file.
func (c Checkpoint) JSON() string {
	whole := append(c.signed(), domain.Field{Key: "signature", Value: c.Signature})
	return domain.Format{ASCII: true, SortKeys: true, Indent: 2}.Encode(whole) + "\n"
}

// KeyID is a short name for a public key: the first 16 hex digits of its SHA-256.
func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])[:16]
}

// Sign makes a checkpoint of head at now, in seconds since 1970, for the log of that name.
func Sign(private ed25519.PrivateKey, log string, head domain.AuditHead, now float64) (Checkpoint, error) {
	if log == "" || !utf8.ValidString(log) || !domain.Printable(log) {
		return Checkpoint{}, unusable("the log name must be printable text")
	}
	at := time.UnixMicro(int64(math.RoundToEven(now * 1e6))).UTC()
	made := Checkpoint{Log: log, Seq: head.Seq, Head: head.EntryHash, MadeAt: at.Format("2006-01-02T15:04:05Z"),
		Key: KeyID(private.Public().(ed25519.PublicKey))}
	made.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, made.signedBytes()))
	return made, nil
}

// SignedBy reports whether public made this checkpoint's signature, over these fields.
func (c Checkpoint) SignedBy(public ed25519.PublicKey) bool {
	if c.Key != KeyID(public) || strings.ContainsAny(c.Signature, "\r\n") { // which Go's decoder would skip
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(c.Signature)
	return err == nil && ed25519.Verify(public, c.signedBytes(), signature)
}

// Parse reads a checkpoint file. The signature is not checked here: see SignedBy.
func Parse(data []byte) (Checkpoint, error) {
	if !utf8.Valid(data) || domain.LoneSurrogate(data) {
		return Checkpoint{}, unusable("it is not JSON")
	}
	value, err := domain.Decode(data)
	if err != nil {
		return Checkpoint{}, unusable("it is not JSON")
	}
	var made Checkpoint
	var its string
	texts := map[string]*string{"format": &its, "head": &made.Head, "key": &made.Key, "log": &made.Log,
		"made_at": &made.MadeAt, "signature": &made.Signature}
	body, ok := value.(domain.Object)
	seq, hasSeq := body.Get("seq")
	ok = ok && hasSeq && len(body) == len(texts)+1
	for name := range texts {
		_, has := body.Get(name)
		ok = ok && has
	}
	if !ok {
		return Checkpoint{}, unusable("it must hold exactly these fields: format, head, key, log, made_at, seq, signature")
	}
	typed := true
	for name, target := range texts {
		value, _ := body.Get(name)
		text, isText := value.(string)
		*target, typed = text, typed && (isText || name == "format")
	}
	if its != format {
		return Checkpoint{}, unusable("its format is not %s", format)
	}
	number, isNumber := seq.(json.Number)
	made.Seq, err = strconv.Atoi(string(number))
	if !typed || !isNumber || err != nil || made.Seq < 0 {
		return Checkpoint{}, unusable("seq must be a whole number and the other fields text")
	}
	return made, nil
}

// AgainstLog says why entries do not contain the entry that this checkpoint signed, or "".
// They must start at entry 1, as a full export or the state store gives them.
func (c Checkpoint) AgainstLog(entries []domain.AuditEntry) string {
	switch {
	case c.Seq == 0 && c.Head == domain.Genesis:
		return ""
	case c.Seq == 0:
		return "it signs an empty log with a non-empty head"
	case len(entries) < c.Seq:
		last := 0
		if n := len(entries); n > 0 {
			last = entries[n-1].Seq
		}
		return fmt.Sprintf("the log ends at entry %d, before entry %d that it signed: entries were removed", last, c.Seq)
	}
	if entry := entries[c.Seq-1]; entry.Seq != c.Seq || entry.EntryHash != c.Head {
		return fmt.Sprintf("entry %d is not the one it signed: the log was rewritten", c.Seq)
	}
	return ""
}

// PrivateKey reads the key that checkpoints are signed with, from an unencrypted PEM file
// that only its owner can read.
func PrivateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, unusable("%s must name the checkpoint signing key file", KeySetting)
	}
	data, mode, err := read(path)
	switch {
	case err != nil:
		return nil, unusable("%s cannot be read", KeySetting)
	case mode.Perm()&0o077 != 0:
		return nil, unusable("%s is readable by other users; run chmod 600 on it", KeySetting)
	}
	var key any
	err = errors.New("no private key")
	if block, _ := pem.Decode(data); block != nil && block.Headers["DEK-Info"] == "" {
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		}
	}
	if err != nil {
		return nil, unusable("%s is not an unencrypted PEM private key", KeySetting)
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, unusable("%s must be an Ed25519 key; make one with `audit keygen`", KeySetting)
	}
	return private, nil
}

// read opens the file once, so that what is read is what the permissions were those of.
func read(path string) ([]byte, fs.FileMode, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New("not a file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<16)) // a key is a few hundred bytes
	return data, info.Mode(), err
}

// PublicKey reads an Ed25519 public key from a PEM file.
func PublicKey(path string) (ed25519.PublicKey, error) {
	name := FileName(path)
	data, _, err := read(path)
	if err != nil {
		return nil, unusable("the public key %s cannot be read", name)
	}
	var key any
	err = errors.New("no public key")
	if block, _ := pem.Decode(data); block != nil {
		switch block.Type {
		case "PUBLIC KEY":
			key, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			key, err = x509.ParsePKCS1PublicKey(block.Bytes)
		}
	}
	if err != nil {
		return nil, unusable("%s is not a PEM public key", name)
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, unusable("%s is not an Ed25519 public key", name)
	}
	return public, nil
}

// WriteKeyPair makes a key pair, the private key readable by its owner only, and returns
// the key's short name. It never replaces a file, so that a key in use is not lost.
func WriteKeyPair(privatePath, publicPath string) (string, error) {
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Lstat(path); err == nil {
			return "", unusable("%s exists; it is not replaced", FileName(path))
		}
	}
	if filepath.Clean(privatePath) == filepath.Clean(publicPath) {
		return "", unusable("the private and the public key need a file each")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", unusable("cannot make a key")
	}
	secret, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", unusable("cannot write a key")
	}
	open, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", unusable("cannot write a key")
	}
	if err := WriteNew(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}), 0o600); err != nil {
		return "", unusable("%s cannot be written", FileName(privatePath))
	}
	if err := WriteNew(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: open}), 0o644); err != nil {
		_ = os.Remove(privatePath) // just made, and of no use without the other
		return "", unusable("%s cannot be written", FileName(publicPath))
	}
	return KeyID(public), nil
}

// WriteNew writes a file that must not exist yet. One that could not be written whole is
// not left behind.
func WriteNew(path string, data []byte, mode fs.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}

// FileName is the last part of a path, for a message: "" for a path that ends in none.
func FileName(path string) string {
	if name := filepath.Base(path); name != "." && name != "/" {
		return name
	}
	return ""
}
