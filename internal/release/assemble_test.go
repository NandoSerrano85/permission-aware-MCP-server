package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

var dated = time.Unix(1_800_000_000, 0).UTC()

// standIn is the least that is a program for a system: its headers.
func standIn(t target) []byte {
	arm := t.processor == "arm64"
	pick := func(intel, other uint32) uint32 {
		if arm {
			return other
		}
		return intel
	}
	var out bytes.Buffer
	put := func(values ...any) {
		for _, v := range values {
			_ = binary.Write(&out, binary.LittleEndian, v)
		}
	}
	switch t.system {
	case "linux":
		out.WriteString("\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 9))
		put(uint16(2), uint16(pick(62, 183)), uint32(1), [3]uint64{}, uint32(0), uint16(64), [5]uint16{})
	case "darwin":
		put(uint32(0xfeedfacf), pick(0x01000007, 0x0100000c), pick(3, 0), uint32(2), [4]uint32{})
	case "windows":
		out.WriteString("MZ" + strings.Repeat("\x00", 58))
		put(uint32(64))
		out.WriteString("PE\x00\x00")
		put(uint16(pick(0x8664, 0xaa64)), [3]uint32{}, [2]uint16{})
		out.Write(make([]byte, 96))
	}
	return out.Bytes()
}

func sbomOf(program []byte) []byte {
	return fmt.Appendf(nil, `{"metadata": {"component": {"name": "server", "purl": "pkg:x?goarch=amd64&goos=y"},
		"properties": [{"name": "cdx:gomod:binary:hash:SHA-256", "value": "%x"}, {"name": "cdx:gomod:build:env:GOARCH", "value": "amd64"}, {"name": "kept", "value": "1"}]},
		"components": [{"name": "a", "version": "v1", "evidence": {"licenses": [{}]}}]}`, sha256.Sum256(program))
}

func parts() (map[target]made, []file) {
	built := map[target]made{}
	for _, system := range []string{"darwin", "linux", "windows"} {
		for _, processor := range []string{"amd64", "arm64"} {
			its := standIn(target{system, processor})
			built[target{system, processor}] = made{its, sbomOf(its)}
		}
	}
	return built, []file{{name: "LICENSE", data: []byte("l")}, {name: "README.md", data: []byte("r")},
		{name: "THIRD_PARTY_LICENSES", data: []byte("t")}, {name: "scopes.example.toml", data: []byte("s")}}
}

// assembled is a release of stand-ins, in folders that are ready to be looked at.
func assembled(t *testing.T, built map[target]made, beside []file) (string, string, error) {
	t.Helper()
	out, image := t.TempDir(), t.TempDir()
	return out, image, assemble(out, image, built, beside, []byte(read(t, "manifest.json")), dated)
}

func TestAReleaseIsCompleteAndEachPartIsWhatItsNameSays(t *testing.T) {
	built, beside := parts()
	out, image, err := assembled(t, built, beside)
	if err != nil {
		t.Fatal(err)
	}
	if err := inspect(out, image, dated); err != nil {
		t.Fatal(err)
	}
	if err := inspect(out, "", dated); err != nil {
		t.Error(err)
	}
	// The list for the macOS bundle says nothing of one processor only.
	universal := read(t, filepath.Join(out, "ticket-mcp_"+domain.Version+"_macos.cdx.json"))
	if strings.Contains(universal, "amd64") || !strings.Contains(universal, `"kept"`) {
		t.Errorf("got %s", universal)
	}
	again, _, err := assembled(t, built, beside)
	if err != nil || read(t, filepath.Join(out, "SHA256SUMS")) != read(t, filepath.Join(again, "SHA256SUMS")) {
		t.Errorf("made twice, it is not the same (%v)", err)
	}
}

func TestAReleaseWithoutOneOfItsProgramsIsNotMade(t *testing.T) {
	for _, missing := range targets {
		built, beside := parts()
		delete(built, missing)
		if _, _, err := assembled(t, built, beside); err == nil || !strings.Contains(err.Error(), missing.system) {
			t.Errorf("without %v: %v", missing, err)
		}
	}
	built, beside := parts()
	other := built[target{"darwin", "arm64"}]
	other.sbom = bytes.Replace(other.sbom, []byte(`"v1"`), []byte(`"v2"`), 1)
	built[target{"darwin", "arm64"}] = other
	if _, _, err := assembled(t, built, beside); err == nil || !strings.Contains(err.Error(), "same modules") {
		t.Errorf("two halves of different modules: %v", err)
	}
}

// Each of these is a mistake that the code above once could make without a test failing.
func TestALookAtAReleaseFindsWhatIsWrong(t *testing.T) {
	prefix := "ticket-mcp_" + domain.Version + "_"
	swap := func(one, other target) func(map[target]made, *[]file) {
		return func(built map[target]made, _ *[]file) { built[one] = built[other] }
	}
	for name, spoil := range map[string]func(map[target]made, *[]file){
		"another processor's program for Linux":   swap(target{"linux", "arm64"}, target{"linux", "amd64"}),
		"another processor's program for Windows": swap(target{"windows", "amd64"}, target{"windows", "arm64"}),
		"another system's program":                swap(target{"linux", "amd64"}, target{"windows", "amd64"}),
		"no example scope file":                   func(_ map[target]made, beside *[]file) { *beside = (*beside)[:3] },
		"no licences":                             func(_ map[target]made, beside *[]file) { *beside = (*beside)[1:2] },
		"an empty licence":                        func(_ map[target]made, beside *[]file) { (*beside)[2].data = nil },
		"the list of another program": func(built map[target]made, _ *[]file) {
			built[target{"linux", "amd64"}] = made{built[target{"linux", "amd64"}].program, sbomOf([]byte("x"))}
		},
		"a list with a serial number": func(built map[target]made, _ *[]file) {
			its := built[target{"linux", "amd64"}]
			its.sbom = bytes.Replace(its.sbom, []byte("{"), []byte(`{"serialNumber": "urn:1",`), 1)
			built[target{"linux", "amd64"}] = its
		},
		"a list without licences": func(built map[target]made, _ *[]file) {
			its := built[target{"linux", "amd64"}]
			its.sbom = bytes.Replace(its.sbom, []byte("[{}]"), []byte("[]"), 1)
			built[target{"linux", "amd64"}] = its
		},
	} {
		built, beside := parts()
		spoil(built, &beside)
		out, image, err := assembled(t, built, beside)
		if err == nil {
			err = inspect(out, image, dated)
		}
		if err == nil {
			t.Errorf("%s: not found", name)
		}
	}
	built, beside := parts()
	for name, spoil := range map[string]func(out, image string) error{
		"a file too many":      func(out, _ string) error { return os.WriteFile(filepath.Join(out, "x"), nil, 0o600) },
		"no bundle":            func(out, _ string) error { return os.Remove(filepath.Join(out, prefix+"macos.mcpb")) },
		"no checksums":         func(out, _ string) error { return os.Remove(filepath.Join(out, "SHA256SUMS")) },
		"old checksums":        func(out, _ string) error { return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte("x"), 0o600) },
		"an empty ARM program": func(_, image string) error { return os.Truncate(filepath.Join(image, "arm64", "ticket-mcp"), 0) },
		"a program only its owner runs": func(_, image string) error {
			return os.Chmod(filepath.Join(image, "amd64", "ticket-mcp"), 0o700)
		},
		"licences only their owner reads": func(_, image string) error { return os.Chmod(filepath.Join(image, "LICENSE"), 0o600) },
		"no folder for the state":         func(_, image string) error { return os.Remove(filepath.Join(image, "state")) },
		"a bundle of the other system": func(out, _ string) error {
			data, err := os.ReadFile(filepath.Join(out, prefix+"windows.mcpb"))
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(out, prefix+"macos.mcpb"), data, 0o600)
		},
	} {
		out, image, err := assembled(t, built, beside)
		if err != nil {
			t.Fatal(err)
		}
		if err := spoil(out, image); err != nil {
			t.Fatal(err)
		}
		if err := inspect(out, image, dated); err == nil {
			t.Errorf("%s: not found", name)
		}
	}
	out, image, err := assembled(t, built, beside)
	if err != nil {
		t.Fatal(err)
	}
	if err := inspect(out, image, dated.Add(time.Second)); err == nil {
		t.Error("files of another date: not found")
	}
	intel, apple := built[target{"darwin", "amd64"}].program, built[target{"darwin", "arm64"}].program
	both, err := universalBinary(intel, apple)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(both[16:], 4096)
	if got, err := runsOn(both); err == nil {
		t.Errorf("a part that begins within a page: %s", got)
	}
}

func TestWhatIsWrittenCanBeReadByEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, nil, 0o600); err != nil { // as a strict umask leaves it
		t.Fatal(err)
	}
	if err := put(path, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if about, err := os.Stat(path); err != nil || about.Mode() != fs.FileMode(0o755) {
		t.Errorf("%v (%v)", about.Mode(), err)
	}
}

func TestTheEnvironmentOfABuildIsItsOwn(t *testing.T) {
	t.Setenv("GOFLAGS", "-race")
	t.Setenv("CGO_CFLAGS", "-O0")
	t.Setenv("GOPROXY", "https://proxy.example")
	got := map[string]string{}
	for _, s := range settings("go9", map[string]string{"GOOS": "linux"}) {
		if name, value, _ := strings.Cut(s, "="); strings.HasPrefix(name, "GO") || strings.HasPrefix(name, "CGO") {
			got[name] = value
		}
	}
	for _, name := range kept {
		if name != "GOPROXY" {
			delete(got, name)
		}
	}
	want := map[string]string{"GOENV": "off", "GOTOOLCHAIN": "go9", "GOWORK": "off", "CGO_ENABLED": "0", "GOAMD64": "v1", "GOARM64": "v8.0",
		"GOFIPS140": "off", "GOOS": "linux", "GOPROXY": "https://proxy.example"}
	if !maps.Equal(got, want) {
		t.Errorf("got %v", slices.Sorted(maps.Keys(got)))
	}
}

func TestEveryTextGoesBesideTheProgram(t *testing.T) {
	version, err := toolchain()
	if err != nil {
		t.Fatal(err)
	}
	beside, err := texts(version)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range beside {
		names = append(names, f.name)
	}
	if !slices.Equal(names, []string{"LICENSE", "README.md", "THIRD_PARTY_LICENSES", "scopes.example.toml"}) || !bytes.Contains(beside[1].data, []byte("/blob/v")) {
		t.Errorf("got %v", names)
	}
}
