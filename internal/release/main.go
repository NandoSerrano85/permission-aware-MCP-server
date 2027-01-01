// Command release builds what a release is made of, into a folder: for each system an
// archive and the list of what is in its program (an SBOM), a desktop bundle for macOS and
// for Windows, and the checksums of them all.
//
//	go run ./internal/release --out dist --image build/image
//
// The image folder is what the Dockerfile copies from: the same Linux programs.
//
// It publishes nothing. The same commit gives the same files, to the byte, on any machine:
// dates come from the commit, and nothing of the machine is written down.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const program = "ticket-mcp"

// sbomTool lists the modules in a built program, in the CycloneDX format.
const sbomTool = "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0"

type target struct{ system, processor string }

func (t target) binary() string {
	if t.system == "windows" {
		return program + ".exe"
	}
	return program
}

var targets = []target{
	{"darwin", "amd64"}, {"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"},
}

// file is one file of an archive.
type file struct {
	name string
	data []byte
	run  bool // whether it is a program
}

func main() {
	out := flag.String("out", "dist", "the folder to write to, which must not hold anything yet")
	image := flag.String("image", "", "also write what the container image is made of to this folder, as new")
	flag.Parse()
	if err := release(*out, *image); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func release(out, image string) error {
	if err := fresh(out); err != nil {
		return err
	}
	if image != "" {
		if err := fresh(image); err != nil {
			return err
		}
	}
	tools, err := os.MkdirTemp("", "release")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tools) }()
	if err := run(map[string]string{"GOBIN": tools}, "go", "install", sbomTool); err != nil {
		return err
	}
	if changed, err := exec.Command("git", "status", "--porcelain").Output(); err != nil {
		return fmt.Errorf("git status: %w", err)
	} else if len(changed) > 0 {
		fmt.Fprintf(os.Stderr, "warning: not a release: nobody can make these files from the commit, since the tree has changes:\n%s", changed)
	}
	date, err := commitDate()
	if err != nil {
		return err
	}
	notices, err := licenses()
	if err != nil {
		return err
	}
	beside := []file{{name: "THIRD_PARTY_LICENSES", data: notices}}
	for name, path := range map[string]string{"LICENSE": "LICENSE", "README.md": "README.md",
		// Not config/scopes.toml, whose presence says that a folder is a checkout.
		"scopes.example.toml": "config/scopes.toml"} {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		beside = append(beside, file{name: name, data: data})
	}
	slices.SortFunc(beside, func(a, b file) int { return strings.Compare(a.name, b.name) })

	built := map[target][]byte{}
	for _, t := range targets {
		name := fmt.Sprintf("%s_%s_%s_%s", program, domain.Version, t.system, t.processor)
		sbom := filepath.Join(out, name+".cdx.json")
		if built[t], err = build(t, filepath.Join(tools, "cyclonedx-gomod"), sbom); err != nil {
			return err
		}
		files := append([]file{{t.binary(), built[t], true}}, beside...)
		if t.system == "windows" {
			err = write(out, name+".zip", zipped, files, date)
		} else {
			err = write(out, name+".tar.gz", tarred, files, date)
		}
		if err != nil {
			return err
		}
	}
	if image != "" {
		if err := imageFolder(image, built, beside); err != nil {
			return err
		}
	}
	manifest, err := os.ReadFile("manifest.json")
	if err != nil {
		return err
	}
	universal, err := universalBinary(built[target{"darwin", "amd64"}], built[target{"darwin", "arm64"}])
	if err != nil {
		return err
	}
	// A bundle says which system it is for, and not which processor. So the one for macOS
	// runs on both, and Windows on ARM runs the other kind by itself.
	for _, bundle := range []struct {
		name, platform string
		program        file
	}{
		{"macos", "darwin", file{"server/" + program, universal, true}},
		{"windows", "win32", file{"server/" + program + ".exe", built[target{"windows", "amd64"}], true}},
	} {
		its, err := manifestFor(manifest, bundle.platform, bundle.program.name)
		if err != nil {
			return err
		}
		files := append([]file{{name: "manifest.json", data: its}, bundle.program}, beside...)
		if err := write(out, fmt.Sprintf("%s_%s_%s.mcpb", program, domain.Version, bundle.name), zipped, files, date); err != nil {
			return err
		}
	}
	return checksums(out)
}

// fresh makes a folder, which must not hold anything yet.
func fresh(folder string) error {
	if there, err := os.ReadDir(folder); err == nil && len(there) > 0 {
		return fmt.Errorf("%s is not empty: what an earlier build left would be released too", folder)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.MkdirAll(folder, 0o755)
}

// run is a command that has to succeed, with these settings besides this process's own.
func run(settings map[string]string, name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Env = os.Environ()
	for setting, value := range settings {
		command.Env = append(command.Env, setting+"="+value)
	}
	if said, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(arguments, " "), err, said)
	}
	return nil
}

// imageFolder writes what the Dockerfile copies: a program for each processor, the licences,
// and an empty folder that becomes the one for the state.
func imageFolder(folder string, built map[target][]byte, beside []file) error {
	for _, processor := range []string{"amd64", "arm64"} {
		at := filepath.Join(folder, processor)
		if err := os.Mkdir(at, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(at, program), built[target{"linux", processor}], 0o755); err != nil {
			return err
		}
	}
	for _, f := range beside {
		if !strings.Contains(f.name, "LICENSE") {
			continue
		}
		if err := os.WriteFile(filepath.Join(folder, f.name), f.data, 0o644); err != nil {
			return err
		}
	}
	return os.Mkdir(filepath.Join(folder, "state"), 0o755)
}

// build is the server for one system, without cgo, so that it needs nothing installed. It
// also writes the list of the modules in it.
func build(t target, lister, sbom string) ([]byte, error) {
	folder, err := os.MkdirTemp("", "release")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(folder) }()
	path := filepath.Join(folder, t.binary())
	settings := map[string]string{"CGO_ENABLED": "0", "GOFLAGS": "", "GOOS": t.system, "GOARCH": t.processor}
	if err := run(settings, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", path, "./cmd/"+program); err != nil {
		return nil, err
	}
	// Without a serial number and a date, which would differ each time.
	if err := run(settings, lister, "bin", "-json", "-noserial", "-notimestamp", "-licenses", "-std",
		"-version", "v"+domain.Version, "-output", sbom, path); err != nil {
		return nil, err
	}
	listed, err := os.ReadFile(sbom)
	if err != nil {
		return nil, err
	}
	if listed, err = withoutTheLister(listed); err != nil {
		return nil, err
	}
	if err := os.WriteFile(sbom, listed, 0o644); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// withoutTheLister takes the checksums of the program that wrote an SBOM out of it: that
// one is built on, and for, whatever machine makes the release. Its name and version stay.
func withoutTheLister(sbom []byte) ([]byte, error) {
	var its map[string]any
	if err := json.Unmarshal(sbom, &its); err != nil {
		return nil, fmt.Errorf("the SBOM: %w", err)
	}
	metadata, _ := its["metadata"].(map[string]any)
	tools, _ := metadata["tools"].([]any)
	if len(tools) == 0 {
		return nil, errors.New("the SBOM does not say what wrote it")
	}
	for _, tool := range tools {
		tool, _ := tool.(map[string]any)
		delete(tool, "hashes")
	}
	return indented(its)
}

func indented(its map[string]any) ([]byte, error) {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(its)
	return text.Bytes(), err
}

func commitDate() (time.Time, error) {
	said, err := exec.Command("git", "log", "-1", "--format=%ct").Output()
	if err != nil {
		return time.Time{}, fmt.Errorf("the date of the commit: %w", err)
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(said)), 10, 64)
	return time.Unix(seconds, 0).UTC(), err
}

var licenseName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([.-].*)?$`)

// licenses is the licence and notice of every module that is in the program on any system,
// and of Go itself: most of them ask to go wherever the program goes.
func licenses() ([]byte, error) {
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, err
	}
	folders := map[string]string{"The Go standard library and runtime": strings.TrimSpace(string(root))}
	for _, t := range targets {
		command := exec.Command("go", "list", "-deps", "-f",
			"{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}", "./cmd/"+program)
		command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOOS="+t.system, "GOARCH="+t.processor)
		said, err := command.Output()
		if err != nil {
			return nil, fmt.Errorf("listing the modules: %w", err)
		}
		for _, line := range strings.Split(string(said), "\n") {
			if module, folder, found := strings.Cut(line, "\t"); found {
				folders[module] = folder
			}
		}
	}
	var text bytes.Buffer
	for _, module := range sorted(folders) {
		found := 0
		entries, err := os.ReadDir(folders[module])
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || !licenseName.MatchString(entry.Name()) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(folders[module], entry.Name()))
			if err != nil {
				return nil, err
			}
			found++
			fmt.Fprintf(&text, "%s\n%s: %s\n%s\n\n%s\n\n", strings.Repeat("=", 78), module, entry.Name(),
				strings.Repeat("=", 78), bytes.TrimSpace(data))
		}
		if found == 0 {
			return nil, fmt.Errorf("%s has no licence file: look at what it asks for before releasing it", module)
		}
	}
	return text.Bytes(), nil
}

func sorted(names map[string]string) []string {
	var all []string
	for name := range names {
		all = append(all, name)
	}
	slices.Sort(all)
	return all
}

// universalBinary is a macOS program for both processors: a header that says where each
// one's begins, and the two programs.
func universalBinary(amd64, arm64 []byte) ([]byte, error) {
	const (
		magic   = 0xcafebabe
		align   = 14 // as a power of two: a page of the larger kind
		machO64 = 0xfeedfacf
	)
	type entry struct{ Processor, Subtype, Offset, Size, Align uint32 }
	var header, body bytes.Buffer
	programs := [][]byte{amd64, arm64}
	_ = binary.Write(&header, binary.BigEndian, []uint32{magic, uint32(len(programs))})
	for _, p := range programs {
		if len(p) < 12 || binary.LittleEndian.Uint32(p) != machO64 {
			return nil, errors.New("not a macOS program")
		}
		for body.Len()%(1<<align) != 0 || body.Len() == 0 {
			body.WriteByte(0) // the header is written over the first page
		}
		_ = binary.Write(&header, binary.BigEndian, entry{binary.LittleEndian.Uint32(p[4:]), binary.LittleEndian.Uint32(p[8:]),
			uint32(body.Len()), uint32(len(p)), align})
		body.Write(p)
	}
	whole := body.Bytes()
	copy(whole, header.Bytes())
	return whole, nil
}

// manifestFor is the desktop bundle's manifest for one system.
func manifestFor(manifest []byte, platform, program string) ([]byte, error) {
	var its map[string]any
	if err := json.Unmarshal(manifest, &its); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	server, _ := its["server"].(map[string]any)
	config, _ := server["mcp_config"].(map[string]any)
	if config == nil {
		return nil, errors.New("manifest.json has no server.mcp_config")
	}
	server["entry_point"], config["command"] = program, "${__dirname}/"+program
	its["version"] = domain.Version
	its["compatibility"] = map[string]any{"platforms": []string{platform}}
	return indented(its)
}

func mode(f file) fs.FileMode {
	if f.run {
		return 0o755
	}
	return 0o644
}

func tarred(files []file, date time.Time) ([]byte, error) {
	var out bytes.Buffer
	packed, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	archive := tar.NewWriter(packed)
	for _, f := range files {
		header := tar.Header{Name: f.name, Mode: int64(mode(f)), Size: int64(len(f.data)), ModTime: date, Format: tar.FormatUSTAR}
		if err := archive.WriteHeader(&header); err != nil {
			return nil, err
		}
		if _, err := archive.Write(f.data); err != nil {
			return nil, err
		}
	}
	err = errors.Join(archive.Close(), packed.Close())
	return out.Bytes(), err
}

func zipped(files []file, date time.Time) ([]byte, error) {
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, f := range files {
		header := zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: date}
		header.SetMode(mode(f))
		into, err := archive.CreateHeader(&header)
		if err != nil {
			return nil, err
		}
		if _, err := into.Write(f.data); err != nil {
			return nil, err
		}
	}
	err := archive.Close()
	return out.Bytes(), err
}

func write(out, name string, pack func([]file, time.Time) ([]byte, error), files []file, date time.Time) error {
	data, err := pack(files, date)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return os.WriteFile(filepath.Join(out, name), data, 0o644)
}

// checksums writes SHA256SUMS, in the form that `sha256sum -c` reads.
func checksums(out string) error {
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	var lines bytes.Buffer
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(out, entry.Name()))
		if err != nil {
			return err
		}
		fmt.Fprintf(&lines, "%x  %s\n", sha256.Sum256(data), entry.Name())
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), lines.Bytes(), 0o644)
}
