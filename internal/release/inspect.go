package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// inspect looks at a release as it is on the disk. It says what has to be there in its own
// words, and asks nothing of the code that made it, so that a part left out is missed.
func inspect(out, image string, date time.Time) error {
	prefix := "ticket-mcp_" + domain.Version + "_"
	archived := map[string][]byte{}
	want := []string{"SHA256SUMS", prefix + "macos.cdx.json", prefix + "macos.mcpb", prefix + "windows.mcpb"}
	programs := map[string][]byte{}
	for name, kind := range map[string]string{
		"darwin_amd64.tar.gz": "darwin/amd64", "darwin_arm64.tar.gz": "darwin/arm64",
		"linux_amd64.tar.gz": "linux/amd64", "linux_arm64.tar.gz": "linux/arm64",
		"windows_amd64.zip": "windows/amd64", "windows_arm64.zip": "windows/arm64",
	} {
		base := prefix + strings.TrimSuffix(strings.TrimSuffix(name, ".zip"), ".tar.gz")
		want = append(want, prefix+name, base+".cdx.json")
		files, err := unpacked(filepath.Join(out, prefix+name), date)
		if err != nil {
			return err
		}
		its := base + "/ticket-mcp"
		if strings.HasPrefix(kind, "windows") {
			its += ".exe"
		}
		if err := complete(files, its, kind, base+"/LICENSE", base+"/README.md", base+"/THIRD_PARTY_LICENSES", base+"/scopes.example.toml"); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		programs[base+".cdx.json"], archived[kind] = files[its].data, files[its].data
	}
	for name, its := range map[string]struct{ platform, program, kind string }{
		"macos":   {"darwin", "server/ticket-mcp", "darwin/amd64 darwin/arm64"},
		"windows": {"win32", "server/ticket-mcp.exe", "windows/amd64"},
	} {
		files, err := unpacked(filepath.Join(out, prefix+name+".mcpb"), date)
		if err != nil {
			return err
		}
		if err := complete(files, its.program, its.kind, "manifest.json", "LICENSE", "README.md", "THIRD_PARTY_LICENSES", "scopes.example.toml"); err != nil {
			return fmt.Errorf("the bundle for %s: %w", name, err)
		}
		var manifest struct {
			Version string
			Server  struct {
				EntryPoint string `json:"entry_point"`
			}
			Compatibility struct{ Platforms []string }
		}
		if err := json.Unmarshal(files["manifest.json"].data, &manifest); err != nil {
			return err
		}
		if manifest.Version != domain.Version || manifest.Server.EntryPoint != its.program || !slices.Equal(manifest.Compatibility.Platforms, []string{its.platform}) {
			return fmt.Errorf("the bundle for %s has the manifest of another: %+v", name, manifest)
		}
		if name == "macos" {
			programs[prefix+"macos.cdx.json"] = files[its.program].data
			intel, apple, err := halves(files[its.program].data)
			if err != nil {
				return err
			}
			if !bytes.Equal(intel, archived["darwin/amd64"]) || !bytes.Equal(apple, archived["darwin/arm64"]) {
				return errors.New("the bundle for macos holds other programs than the archives")
			}
		} else if !bytes.Equal(files[its.program].data, archived[its.kind]) {
			return fmt.Errorf("the bundle for %s holds another program than the archive", name)
		}
	}
	for name, program := range programs {
		if err := listsProgram(filepath.Join(out, name), program); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := summed(out, want); err != nil {
		return err
	}
	if image == "" {
		return nil
	}
	return inspectImage(image, archived["linux/amd64"], archived["linux/arm64"])
}

// halves are the two programs in one for both kinds of Mac.
func halves(program []byte) (intel, apple []byte, err error) {
	both, err := macho.NewFatFile(bytes.NewReader(program))
	if err != nil {
		return nil, nil, err
	}
	part := func(n int) []byte {
		at := both.Arches[n].FatArchHeader
		return program[at.Offset : at.Offset+at.Size]
	}
	return part(0), part(1), nil
}

// member is a file in an archive, or in a folder.
type member struct {
	mode fs.FileMode
	data []byte
}

func unpacked(path string, date time.Time) (map[string]member, error) {
	whole, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	files := map[string]member{}
	keep := func(name string, mode fs.FileMode, dated time.Time, from io.Reader) error {
		data, err := io.ReadAll(from)
		if _, twice := files[name]; twice || !dated.Equal(date) {
			return fmt.Errorf("%s: %s is there twice, or dated %s and not %s", path, name, dated, date)
		}
		files[name] = member{mode, data}
		return err
	}
	if strings.HasSuffix(path, ".tar.gz") {
		packed, err := gzip.NewReader(bytes.NewReader(whole))
		if err != nil {
			return nil, err
		}
		for archive := tar.NewReader(packed); ; {
			header, err := archive.Next()
			if errors.Is(err, io.EOF) {
				return files, nil
			}
			if err != nil {
				return nil, err
			}
			if header.Uid != 0 || header.Gid != 0 || header.Uname != "" {
				return nil, fmt.Errorf("%s: %s names an account of this machine", path, header.Name)
			}
			if err := keep(header.Name, header.FileInfo().Mode(), header.ModTime, archive); err != nil {
				return nil, err
			}
		}
	}
	archive, err := zip.NewReader(bytes.NewReader(whole), int64(len(whole)))
	if err != nil {
		return nil, err
	}
	for _, f := range archive.File {
		from, err := f.Open()
		if err != nil {
			return nil, err
		}
		if err := keep(f.Name, f.Mode(), f.Modified, from); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// complete says whether a program for these systems and these texts are there, and no more.
func complete(files map[string]member, program, kinds string, texts ...string) error {
	want := append(slices.Clone(texts), program)
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, want) {
		return fmt.Errorf("it holds %v, and not %v", got, want)
	}
	for name, f := range files {
		mode := fs.FileMode(0o644)
		if name == program {
			mode = 0o755
		}
		if f.mode != mode || len(f.data) == 0 {
			return fmt.Errorf("%s: mode %v, %d bytes", name, f.mode, len(f.data))
		}
	}
	if got, err := runsOn(files[program].data); err != nil || got != kinds {
		return fmt.Errorf("%s runs on %q, and not on %q (%v)", program, got, kinds, err)
	}
	return nil
}

// runsOn is the system and processor that a program is for, read from the program. One for
// both kinds of Mac has two, each on a page of its own.
func runsOn(data []byte) (string, error) {
	from := bytes.NewReader(data)
	mac := map[macho.Cpu]string{macho.CpuAmd64: "darwin/amd64", macho.CpuArm64: "darwin/arm64"}
	switch {
	case bytes.HasPrefix(data, []byte(elf.ELFMAG)):
		its, err := elf.NewFile(from)
		if err != nil {
			return "", err
		}
		return map[elf.Machine]string{elf.EM_X86_64: "linux/amd64", elf.EM_AARCH64: "linux/arm64"}[its.Machine], nil
	case bytes.HasPrefix(data, []byte("MZ")):
		its, err := pe.NewFile(from)
		if err != nil {
			return "", err
		}
		return map[uint16]string{pe.IMAGE_FILE_MACHINE_AMD64: "windows/amd64", pe.IMAGE_FILE_MACHINE_ARM64: "windows/arm64"}[its.Machine], nil
	case bytes.HasPrefix(data, []byte{0xca, 0xfe, 0xba, 0xbe}):
		its, err := macho.NewFatFile(from)
		if err != nil {
			return "", err
		}
		var kinds []string
		for _, one := range its.Arches {
			if one.Offset%(16<<10) != 0 {
				return "", fmt.Errorf("the part for %v begins within a page", one.Cpu)
			}
			kinds = append(kinds, mac[one.Cpu])
		}
		return strings.Join(kinds, " "), nil
	}
	its, err := macho.NewFile(from)
	if err != nil {
		return "", err
	}
	return mac[its.Cpu], nil
}

// listsProgram says whether an SBOM is of this program, names licences, and holds nothing
// that differs each time.
func listsProgram(path string, program []byte) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var its struct {
		SerialNumber string
		Metadata     struct {
			Timestamp  string
			Properties []struct{ Name, Value string }
			Component  struct {
				Version    string
				Properties []struct{ Name, Value string }
			}
		}
		Components []struct {
			Name     string
			Evidence struct{ Licenses []any }
			Licenses []any
		}
	}
	if err := json.Unmarshal(data, &its); err != nil {
		return err
	}
	if its.SerialNumber != "" || its.Metadata.Timestamp != "" {
		return errors.New("a number or a date in it differs each time")
	}
	licensed, standard := 0, false
	for _, c := range its.Components {
		standard = standard || c.Name == "std"
		if len(c.Licenses)+len(c.Evidence.Licenses) > 0 {
			licensed++
		}
	}
	if licensed == 0 || !standard || its.Metadata.Component.Version != "v"+domain.Version {
		return fmt.Errorf("it names %d licences, the standard library: %t, and version %q", licensed, standard, its.Metadata.Component.Version)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(program))
	for _, p := range slices.Concat(its.Metadata.Properties, its.Metadata.Component.Properties) {
		if p.Name == "cdx:gomod:binary:hash:SHA-256" && p.Value == sum {
			return nil
		}
	}
	return errors.New("it is of another program")
}

// summed says whether these files are in the folder, no other, and SHA256SUMS has them all.
func summed(out string, want []string) error {
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	var got []string
	var sums bytes.Buffer
	for _, entry := range entries {
		if got = append(got, entry.Name()); entry.Name() == "SHA256SUMS" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(out, entry.Name()))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), entry.Name())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("the release is %v, and not %v", got, want)
	}
	if said, err := os.ReadFile(filepath.Join(out, "SHA256SUMS")); err != nil || !bytes.Equal(said, sums.Bytes()) {
		return fmt.Errorf("SHA256SUMS is not of these files (%v)", err)
	}
	return nil
}

// inspectImage looks at what the image is made of. The programs in it must be the archives'.
func inspectImage(image string, amd64, arm64 []byte) error {
	got := map[string]member{}
	folders := map[string]bool{}
	err := filepath.WalkDir(image, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == image {
			return err
		}
		about, err := entry.Info()
		if err != nil {
			return err
		}
		name, err := filepath.Rel(image, path)
		if err != nil {
			return err
		}
		if name = filepath.ToSlash(name); entry.IsDir() {
			folders[name] = about.Mode().Perm() == 0o755 || runtime.GOOS == "windows"
			return nil
		}
		mode := about.Mode()
		if runtime.GOOS == "windows" { // whose files have no such mode, and docker gives them one
			if mode = 0o644; strings.HasSuffix(name, "/ticket-mcp") {
				mode = 0o755
			}
		}
		data, err := os.ReadFile(path)
		got[name] = member{mode, data}
		return err
	})
	if err != nil {
		return err
	}
	if !maps.Equal(folders, map[string]bool{"amd64": true, "arm64": true, "state": true}) {
		return fmt.Errorf("the image's folders are %v", folders)
	}
	if !bytes.Equal(got["amd64/ticket-mcp"].data, amd64) || !bytes.Equal(got["arm64/ticket-mcp"].data, arm64) {
		return errors.New("the image holds other programs than the archives")
	}
	intel := map[string]member{"LICENSE": got["LICENSE"], "THIRD_PARTY_LICENSES": got["THIRD_PARTY_LICENSES"], "amd64/ticket-mcp": got["amd64/ticket-mcp"]}
	arm := map[string]member{"arm64/ticket-mcp": got["arm64/ticket-mcp"]}
	if len(got) != len(intel)+len(arm) {
		return fmt.Errorf("the image is made of %v", slices.Sorted(maps.Keys(got)))
	}
	return errors.Join(complete(intel, "amd64/ticket-mcp", "linux/amd64", "LICENSE", "THIRD_PARTY_LICENSES"),
		complete(arm, "arm64/ticket-mcp", "linux/arm64"))
}
