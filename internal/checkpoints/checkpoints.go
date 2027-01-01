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
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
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
	// Strict, so that a signature has one spelling: its last character has bits to spare.
	signature, err := base64.StdEncoding.Strict().DecodeString(c.Signature)
	return err == nil && ed25519.Verify(public, c.signedBytes(), signature)
}

// ReadFile reads a checkpoint from a file or a pipe, and no more of it than one can hold.
func ReadFile(path string) (Checkpoint, error) {
	file, err := os.Open(path)
	if err != nil {
		return Checkpoint{}, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, longest+1))
	switch {
	case err != nil:
		return Checkpoint{}, err
	case len(data) > longest:
		return Checkpoint{}, unusable("it is longer than a checkpoint")
	}
	return Parse(data)
}

// Parse reads a checkpoint file. The signature is not checked here: see SignedBy.
func Parse(data []byte) (Checkpoint, error) {
	value, err := domain.DecodeRecord(data)
	if err != nil {
		return Checkpoint{}, unusable("it %v", err)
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

// The types of the PEM blocks that hold a key, as the Python server takes them. Only the
// first type of each can hold an Ed25519 key.
var (
	privateTypes = []string{"PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"}
	publicTypes  = []string{"PUBLIC KEY", "RSA PUBLIC KEY"}
)

// A key is a few hundred bytes, and so is a checkpoint.
const longest = 1 << 16

var ed25519ID = asn1.ObjectIdentifier{1, 3, 101, 112}

// find is the first block of one of these types, whatever else is in the file: a key file
// may hold both halves of a pair, or say in words what it is for.
func find(data []byte, types []string) *pem.Block {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	for {
		block, rest := pem.Decode(data)
		if block == nil || slices.Contains(types, block.Type) {
			return block
		}
		data = rest
	}
}

// anotherKind reports whether a block holds a key that is not an Ed25519 key. Go cannot read
// every kind there is, so it is told by its form: one ASN.1 sequence, which in the general
// types names its algorithm.
func anotherKind(block *pem.Block, general string) bool {
	var whole asn1.RawValue
	rest, err := asn1.Unmarshal(block.Bytes, &whole)
	if err != nil || len(rest) > 0 || !whole.IsCompound || whole.Tag != asn1.TagSequence {
		return false
	}
	if block.Headers["DEK-Info"] != "" { // locked, whatever its bytes look like
		return false
	}
	if block.Type != general {
		return true
	}
	inside := whole.Bytes
	var version int
	if general == privateTypes[0] {
		if inside, err = asn1.Unmarshal(inside, &version); err != nil {
			return false
		}
	}
	var algorithm pkix.AlgorithmIdentifier
	_, err = asn1.Unmarshal(inside, &algorithm)
	return err == nil && !algorithm.Algorithm.Equal(ed25519ID)
}

// alone reports whether a block holds one ASN.1 value and nothing after it.
func alone(block *pem.Block) bool {
	var whole asn1.RawValue
	rest, err := asn1.Unmarshal(block.Bytes, &whole)
	return err == nil && len(rest) == 0
}

// onWindows refuses a signing key there: the permissions that Go reports say nothing about
// who can read a file, so neither could the server.
func onWindows() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return unusable("a checkpoint signing key cannot be made or used on Windows, where the server cannot tell who else can read it")
}

// PrivateKey reads the key that checkpoints are signed with, from an unencrypted PEM file
// that only its owner can read.
func PrivateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, unusable("%s must name the checkpoint signing key file", KeySetting)
	}
	if err := onWindows(); err != nil {
		return nil, err
	}
	data, mode, err := read(path, true)
	switch {
	case errors.Is(err, errNotAFile):
		return nil, unusable("%s must be a file: the permissions of a pipe do not say who can read the key", KeySetting)
	case err != nil:
		return nil, unusable("%s cannot be read", KeySetting)
	case mode.Perm()&0o077 != 0:
		return nil, unusable("%s is readable by other users; run chmod 600 on it", KeySetting)
	}
	block := find(data, privateTypes)
	if block != nil && block.Type != "ENCRYPTED PRIVATE KEY" {
		if anotherKind(block, privateTypes[0]) {
			return nil, unusable("%s must be an Ed25519 key; make one with `audit keygen`", KeySetting)
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil && alone(block) {
			if private, ok := key.(ed25519.PrivateKey); ok {
				return private, nil
			}
		}
	}
	return nil, unusable("%s is not an unencrypted PEM private key", KeySetting)
}

var errNotAFile = errors.New("not a file")

// read opens the file once, so that what is read is what the mode was that of. Where only a
// file will do, a pipe is refused without waiting for someone to write to it.
func read(path string, fileOnly bool) ([]byte, fs.FileMode, error) {
	flags := os.O_RDONLY
	if fileOnly {
		flags |= syscall.O_NONBLOCK
	}
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	if fileOnly && !info.IsDir() && !info.Mode().IsRegular() {
		return nil, 0, errNotAFile
	}
	data, err := io.ReadAll(io.LimitReader(file, longest))
	return data, info.Mode(), err
}

// PublicKey reads an Ed25519 public key from a PEM file, or from a pipe.
func PublicKey(path string) (ed25519.PublicKey, error) {
	name := FileName(path)
	data, _, err := read(path, false)
	if err != nil {
		return nil, unusable("the public key %s cannot be read", name)
	}
	if block := find(data, publicTypes); block != nil {
		if anotherKind(block, publicTypes[0]) {
			return nil, unusable("%s is not an Ed25519 public key", name)
		}
		if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if public, ok := key.(ed25519.PublicKey); ok {
				return public, nil
			}
		}
	}
	return nil, unusable("%s is not a PEM public key", name)
}

// WriteKeyPair makes a key pair, the private key readable by its owner only, and returns
// the key's short name. It never replaces a file, so that a key in use is not lost.
func WriteKeyPair(privatePath, publicPath string) (string, error) {
	if err := onWindows(); err != nil {
		return "", err
	}
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Lstat(path); err == nil {
			return "", unusable("%s exists; it is not replaced", FileName(path))
		}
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
		_ = os.Remove(privatePath)       // just made, and of no use without the other
		if errors.Is(err, fs.ErrExist) { // it was not there a moment ago, so it is the private key
			return "", unusable("the private and the public key need a file each")
		}
		return "", unusable("%s cannot be written", FileName(publicPath))
	}
	return KeyID(public), nil
}

// WriteNew writes a file that must not exist yet. One that could not be written whole is
// not left behind.
func WriteNew(path string, data []byte, mode fs.FileMode) error {
	return writeNew(path, mode, func(file io.Writer) error {
		_, err := file.Write(data)
		return err
	})
}

func writeNew(path string, mode fs.FileMode, write func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err = errors.Join(write(file), file.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}

// FileName is the last part of a path, for a message: "" for a path that has none. Whoever
// sends a file chooses its name, so what does not print is made visible.
func FileName(path string) string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == filepath.Separator })
	for _, part := range slices.Backward(parts) {
		if part != "." {
			return domain.Visible(part)
		}
	}
	return ""
}
