// Command release builds what a release is made of, into a folder: for each system an
// archive and the list of what is in its program (an SBOM), a desktop bundle for macOS and
// for Windows, and the checksums of them all.
//
//	go run ./internal/release --out dist --image build/image
//
// The image folder is what the Dockerfile copies from: the same Linux programs.
//
// It publishes nothing. The same commit gives the same files, to the byte, on any machine:
// the Go version is go.mod's, dates come from the commit, and nothing of the machine, its
// settings or the clone's tags goes into a file. What was made is looked at before it ends.
//
//	go run ./internal/release --ready v1.2.3
//
// This only says whether that tag can be released from this tree.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const program = "ticket-mcp"

// sbomTool lists the modules in a built program, in the CycloneDX format. The module in
// toolsFolder says which version.
const (
	sbomTool    = "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod"
	toolsFolder = "internal/release/tools"
)

const repository = "https://github.com/NandoSerrano85/permission-aware-MCP-server"

type target struct{ system, processor string }

func (t target) binary() string { return program + suffix(t.system) }

func suffix(system string) string {
	if system == "windows" {
		return ".exe"
	}
	return ""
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

// made is the server for one system, and the list of what is in it.
type made struct{ program, sbom []byte }

func main() {
	out := flag.String("out", "dist", "the folder to write to, which must not hold anything yet")
	image := flag.String("image", "", "also write what the container image is made of to this folder, as new")
	changes := flag.Bool("allow-changes", false, "build also if the tree is not as it was committed: for a trial, not for a release")
	tag := flag.String("ready", "", "build nothing, and say whether this tag can be released")
	flag.Parse()
	var err error
	if *tag != "" {
		err = ready(*tag)
	} else {
		err = release(*out, *image, *changes)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ready is nil if a tag names this tree's version and the changelog says what is in it.
func ready(tag string) error {
	if !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(tag) {
		return fmt.Errorf("%s: only a plain version is released, such as v1.2.3; a prerelease would become the latest one", tag)
	}
	if tag != "v"+domain.Version {
		return fmt.Errorf("the tag is %s and the server's version is %s", tag, domain.Version)
	}
	changelog, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		return err
	}
	return described(string(changelog), domain.Version)
}

// described is nil if the changelog's newest section is this version's, and nothing waits
// under "Unreleased", which would be in the release and in no section of it.
func described(changelog, version string) error {
	_, sections, found := strings.Cut("\n"+changelog, "\n## ")
	if !found {
		return errors.New("CHANGELOG.md has no section")
	}
	for _, section := range strings.Split(sections, "\n## ") {
		title, text, _ := strings.Cut(section, "\n")
		title, text = strings.TrimSpace(title), strings.TrimSpace(text)
		switch {
		case title == version && text != "":
			return nil
		case title == "Unreleased" && text == "":
			continue
		case title == "Unreleased":
			return fmt.Errorf("CHANGELOG.md has changes under Unreleased: move them to a section for %s", version)
		}
		return fmt.Errorf("the newest section of CHANGELOG.md is %q, and not one for %s that says something", title, version)
	}
	return fmt.Errorf("CHANGELOG.md has no section for %s", version)
}

func release(out, image string, changes bool) error {
	if err := fresh(out); err != nil {
		return err
	}
	if image != "" {
		if err := fresh(image); err != nil {
			return err
		}
	}
	commit, date, err := commitOf(changes)
	if err != nil {
		return err
	}
	tools, err := os.MkdirTemp("", "release")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tools) }()
	if !strings.HasSuffix(commit, withChanges) {
		leave, err := enter(commit, filepath.Join(tools, "source"), &out, &image)
		if err != nil {
			return err
		}
		defer leave()
	}
	goVersion, err := toolchain()
	if err != nil {
		return err
	}
	lister := filepath.Join(tools, "cyclonedx-gomod"+suffix(runtime.GOOS))
	if err := run(settings(goVersion, nil), "go", "build", "-C", toolsFolder, "-o", lister, sbomTool); err != nil {
		return err
	}
	beside, err := texts(goVersion)
	if err != nil {
		return err
	}
	built := map[target]made{}
	for _, t := range targets {
		if built[t], err = build(t, goVersion, commit, lister); err != nil {
			return err
		}
	}
	manifest, err := os.ReadFile("manifest.json")
	if err != nil {
		return err
	}
	return assemble(out, image, built, beside, manifest, date)
}

// texts is what goes beside the program, wherever it goes.
func texts(goVersion string) ([]file, error) {
	notices, err := licenses(goVersion)
	if err != nil {
		return nil, err
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return nil, err
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		return nil, err
	}
	scopes, err := os.ReadFile("config/scopes.toml")
	if err != nil {
		return nil, err
	}
	return []file{
		{name: "LICENSE", data: license},
		{name: "README.md", data: withWholeLinks(readme)},
		{name: "THIRD_PARTY_LICENSES", data: notices},
		// Not config/scopes.toml, whose presence says that a folder is a checkout.
		{name: "scopes.example.toml", data: scopes},
	}, nil
}

var link = regexp.MustCompile(`(!?)\[[^\]]*\]\(([^)\s]+)\)`)

// withWholeLinks is the README for somebody who has only that file: what it links to in the
// repository is there as it was in this version.
func withWholeLinks(readme []byte) []byte {
	return link.ReplaceAllFunc(readme, func(whole []byte) []byte {
		parts := link.FindSubmatch(whole)
		to := string(parts[2])
		if strings.HasPrefix(to, "#") || strings.Contains(to, ":") || to == "LICENSE" {
			return whole
		}
		kind := "/blob/v"
		if len(parts[1]) > 0 { // a picture
			kind = "/raw/v"
		}
		return append(whole[:len(whole)-len(to)-1:len(whole)-len(to)-1], repository+kind+domain.Version+"/"+to+")"...)
	})
}

// assemble writes every file of a release, and the image's folder if one is named. Then it
// looks at them.
func assemble(out, image string, built map[target]made, beside []file, manifest []byte, date time.Time) error {
	for _, t := range targets {
		if len(built[t].program) == 0 {
			return fmt.Errorf("there is no program for %s on %s", t.system, t.processor)
		}
		name := fmt.Sprintf("%s_%s_%s_%s", program, domain.Version, t.system, t.processor)
		if err := put(filepath.Join(out, name+".cdx.json"), built[t].sbom, 0o644); err != nil {
			return err
		}
		// In a folder of their own, so that unpacking puts no README.md over another.
		files := []file{{name + "/" + t.binary(), built[t].program, true}}
		for _, f := range beside {
			files = append(files, file{name + "/" + f.name, f.data, f.run})
		}
		ending, pack := ".tar.gz", tarred
		if t.system == "windows" {
			ending, pack = ".zip", zipped
		}
		if err := write(out, name+ending, pack, files, date); err != nil {
			return err
		}
	}
	if image != "" {
		if err := imageFolder(image, built, beside); err != nil {
			return err
		}
	}
	intel, apple := built[target{"darwin", "amd64"}], built[target{"darwin", "arm64"}]
	universal, err := universalBinary(intel.program, apple.program)
	if err != nil {
		return err
	}
	listed, err := universalSBOM(intel.sbom, apple.sbom, universal)
	if err != nil {
		return err
	}
	if err := put(filepath.Join(out, program+"_"+domain.Version+"_macos.cdx.json"), listed, 0o644); err != nil {
		return err
	}
	// A bundle says which system it is for, and not which processor. So the one for macOS
	// runs on both, and Windows on ARM runs the other kind by itself.
	for _, bundle := range []struct {
		name, platform string
		program        file
	}{
		{"macos", "darwin", file{"server/" + program, universal, true}},
		{"windows", "win32", file{"server/" + program + ".exe", built[target{"windows", "amd64"}].program, true}},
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
	if err := checksums(out); err != nil {
		return err
	}
	return inspect(out, image, date)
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

// toolchain is the Go version that go.mod names, which a release is built with whatever
// version is installed.
func toolchain() (string, error) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		return "", err
	}
	named := regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)$`).FindSubmatch(data)
	if named == nil {
		return "", errors.New("go.mod does not name one version of Go")
	}
	return "go" + string(named[1]), nil
}

// kept is what the Go command may be told by this machine: where to get modules from and
// where to keep things. Everything else of the kind could change the files that are made.
var kept = []string{"GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "GOPROXY", "GONOPROXY", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GOAUTH"}

// settings is the environment of a Go command: this process's, without what could change
// what is built, and with its choices made.
func settings(goVersion string, more map[string]string) []string {
	var all []string
	for _, setting := range os.Environ() {
		name, _, _ := strings.Cut(setting, "=")
		if (strings.HasPrefix(name, "GO") || strings.HasPrefix(name, "CGO_")) && !slices.Contains(kept, name) {
			continue
		}
		all = append(all, setting)
	}
	all = append(all, "GOENV=off", "GOTOOLCHAIN="+goVersion, "GOWORK=off", "CGO_ENABLED=0", "GOAMD64=v1", "GOARM64=v8.0", "GOFIPS140=off")
	for name, value := range more {
		all = append(all, name+"="+value)
	}
	return all
}

func (t target) settings(goVersion string) []string {
	return settings(goVersion, map[string]string{"GOOS": t.system, "GOARCH": t.processor})
}

// run is a command that has to succeed, in this environment.
func run(environment []string, name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Env = environment
	if said, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(arguments, " "), err, said)
	}
	return nil
}

// put writes a file that anybody may read, whatever this process's umask.
func put(path string, data []byte, mode fs.FileMode) error {
	return errors.Join(os.WriteFile(path, data, mode), os.Chmod(path, mode))
}

func folder(path string) error {
	return errors.Join(os.Mkdir(path, 0o755), os.Chmod(path, 0o755))
}

// imageFolder writes what the Dockerfile copies: a program for each processor, the licences,
// and an empty folder that becomes the one for the state.
func imageFolder(at string, built map[target]made, beside []file) error {
	for _, processor := range []string{"amd64", "arm64"} {
		if err := folder(filepath.Join(at, processor)); err != nil {
			return err
		}
		if err := put(filepath.Join(at, processor, program), built[target{"linux", processor}].program, 0o755); err != nil {
			return err
		}
	}
	for _, f := range beside {
		if !strings.Contains(f.name, "LICENSE") {
			continue
		}
		if err := put(filepath.Join(at, f.name), f.data, 0o644); err != nil {
			return err
		}
	}
	return folder(filepath.Join(at, "state"))
}

// compile makes the server for one system, without cgo, so that it needs nothing installed.
// Go would write the clone's tags and state into it. Instead it is given the commit.
func compile(t target, goVersion, commit, path string) error {
	if err := run(t.settings(goVersion), "go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags=-s -w -X github.com/NandoSerrano85/permission-aware-MCP-server/internal/cli.commit="+commit,
		"-o", path, "./cmd/"+program); err != nil {
		return err
	}
	its, err := buildinfo.ReadFile(path)
	if err != nil {
		return err
	}
	return madeAs(its, t, goVersion)
}

// madeAs is nil if a program says that it was made for this system, as above.
func madeAs(its *buildinfo.BuildInfo, t target, goVersion string) error {
	want := map[string]string{"GOOS": t.system, "GOARCH": t.processor, "CGO_ENABLED": "0", "-trimpath": "true"}
	switch t.processor {
	case "amd64":
		want["GOAMD64"] = "v1"
	case "arm64":
		want["GOARM64"] = "v8.0"
	}
	for _, s := range its.Settings {
		if value, asked := want[s.Key]; asked && value == s.Value {
			delete(want, s.Key)
		} else if strings.HasPrefix(s.Key, "vcs") {
			return fmt.Errorf("the program for %v holds %s, which is of this clone", t, s.Key)
		}
	}
	if len(want) > 0 || its.GoVersion != goVersion {
		return fmt.Errorf("the program for %v was made with %s, and not with %s and %v", t, its.GoVersion, goVersion, want)
	}
	return nil
}

// build is the server for one system and the list of the modules in it.
func build(t target, goVersion, commit, lister string) (made, error) {
	at, err := os.MkdirTemp("", "release")
	if err != nil {
		return made{}, err
	}
	defer func() { _ = os.RemoveAll(at) }()
	path, sbom := filepath.Join(at, t.binary()), filepath.Join(at, "sbom.json")
	if err := compile(t, goVersion, commit, path); err != nil {
		return made{}, err
	}
	// Read before another program is run on it.
	its, err := os.ReadFile(path)
	if err != nil {
		return made{}, err
	}
	// Without a serial number and a date, which would differ each time.
	if err := run(t.settings(goVersion), lister, "bin", "-json", "-noserial", "-notimestamp", "-licenses", "-std",
		"-version", "v"+domain.Version, "-output", sbom, path); err != nil {
		return made{}, err
	}
	listed, err := os.ReadFile(sbom)
	if err != nil {
		return made{}, err
	}
	listed, err = withoutTheLister(listed)
	return made{its, listed}, err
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

// hashProperty is how the lister writes down which program an SBOM is of.
const hashProperty = "cdx:gomod:binary:hash:"

// universalSBOM is the list for the macOS program that holds two: the modules of both,
// which must be the same, and that program's own checksum.
func universalSBOM(intel, apple, universal []byte) ([]byte, error) {
	var its, other map[string]any
	if err := errors.Join(json.Unmarshal(intel, &its), json.Unmarshal(apple, &other)); err != nil {
		return nil, fmt.Errorf("the SBOM: %w", err)
	}
	if !reflect.DeepEqual(modules(its), modules(other)) || len(modules(its)) == 0 {
		return nil, errors.New("the two macOS programs are not made of the same modules")
	}
	metadata, _ := its["metadata"].(map[string]any)
	component, _ := metadata["component"].(map[string]any)
	if component == nil {
		return nil, errors.New("the SBOM does not say what it is of")
	}
	properties := []any{map[string]any{"name": hashProperty + "SHA-256", "value": fmt.Sprintf("%x", sha256.Sum256(universal))}}
	for _, p := range slices.Concat(list(metadata["properties"]), list(component["properties"])) {
		p, _ := p.(map[string]any)
		name, _ := p["name"].(string)
		if !strings.HasPrefix(name, hashProperty) && !strings.Contains(name, "ARCH") && !strings.Contains(name, "AMD64") {
			properties = append(properties, p)
		}
	}
	delete(component, "properties")
	metadata["properties"] = properties
	if purl, _ := component["purl"].(string); purl != "" {
		component["purl"] = strings.Replace(purl, "goarch=amd64&", "", 1)
	}
	return indented(its)
}

func list(of any) []any {
	its, _ := of.([]any)
	return its
}

// modules is the name and version of each module in an SBOM.
func modules(sbom map[string]any) []string {
	var all []string
	for _, c := range list(sbom["components"]) {
		c, _ := c.(map[string]any)
		all = append(all, fmt.Sprint(c["name"], "@", c["version"]))
	}
	slices.Sort(all)
	return all
}

func indented(its map[string]any) ([]byte, error) {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(its)
	return text.Bytes(), err
}

// enter makes the files of a commit in a new folder and goes there, until leave is called. So
// a file that git ignores, which its status does not show and Go would compile, is in no
// release. The paths are made to mean what they did.
func enter(commit, source string, paths ...*string) (leave func(), err error) {
	before, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		if *path != "" {
			if *path, err = filepath.Abs(*path); err != nil {
				return nil, err
			}
		}
	}
	packed, err := exec.Command("git", "archive", "--format=tar", commit).Output()
	if err != nil {
		return nil, fmt.Errorf("git archive: %w", err)
	}
	if err := os.Mkdir(source, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for archive := tar.NewReader(bytes.NewReader(packed)); ; {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		name := filepath.FromSlash(strings.TrimSuffix(header.Name, "/"))
		switch header.Typeflag {
		case tar.TypeXGlobalHeader: // the commit's name
		case tar.TypeDir:
			err = root.Mkdir(name, 0o755)
		case tar.TypeReg:
			var data []byte
			if data, err = io.ReadAll(archive); err == nil {
				err = root.WriteFile(name, data, 0o644)
			}
		default:
			err = fmt.Errorf("%s is neither a file nor a folder", header.Name)
		}
		if err != nil {
			return nil, err
		}
	}
	return func() { _ = os.Chdir(before) }, os.Chdir(source)
}

// withChanges comes after the commit for a tree that is not as it was committed.
const withChanges = "+changes"

// commitOf is which commit this tree is, and its date.
func commitOf(changes bool) (string, time.Time, error) {
	said, err := exec.Command("git", "log", "-1", "--format=%H %ct").Output()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("which commit this is: %w", err)
	}
	commit, date, _ := strings.Cut(strings.TrimSpace(string(said)), " ")
	seconds, err := strconv.ParseInt(date, 10, 64)
	if err != nil {
		return "", time.Time{}, err
	}
	changed, err := exec.Command("git", "status", "--porcelain", "--untracked-files=all").Output()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("git status: %w", err)
	}
	if len(changed) > 0 {
		if !changes {
			return "", time.Time{}, fmt.Errorf("the tree is not as it was committed, so nobody else could make these files. "+
				"For a trial, allow it with --allow-changes (make release CHANGES=1):\n%s", changed)
		}
		commit += withChanges
	}
	return commit, time.Unix(seconds, 0).UTC(), nil
}

var licenseName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([.-].*)?$`)

// module is where a module is, and the folders of those of its packages that are in the program.
type module struct {
	root    string
	folders map[string]bool
}

// licenses is the licence and notice of every module that is in the program on any system,
// and of Go itself: most of them ask to go wherever the program goes.
func licenses(goVersion string) ([]byte, error) {
	command := exec.Command("go", "env", "GOROOT")
	command.Env = settings(goVersion, nil)
	root, err := command.Output()
	if err != nil {
		return nil, err
	}
	all := map[string]module{"The Go standard library and runtime": {root: strings.TrimSpace(string(root))}}
	for _, t := range targets {
		command := exec.Command("go", "list", "-deps", "-f",
			"{{$d := .Dir}}{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}\t{{$d}}{{end}}{{end}}", "./cmd/"+program)
		command.Env = t.settings(goVersion)
		said, err := command.Output()
		if err != nil {
			return nil, fmt.Errorf("listing the modules: %w", err)
		}
		for _, line := range strings.Split(string(said), "\n") {
			if parts := strings.Split(strings.TrimSpace(line), "\t"); len(parts) == 3 {
				if _, known := all[parts[0]]; !known {
					all[parts[0]] = module{parts[1], map[string]bool{}}
				}
				all[parts[0]].folders[parts[2]] = true
			}
		}
	}
	var text bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(all)) {
		found, err := all[name].licenses()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, f := range found {
			rule := strings.Repeat("=", 78)
			fmt.Fprintf(&text, "%s\n%s: %s\n%s\n\n%s\n\n", rule, name, f.name, rule, bytes.TrimSpace(f.data))
		}
	}
	return text.Bytes(), nil
}

// licenses is what a module asks for: the files of its top folder, and of each folder from
// there to a package that is in the program, since part of a module can have a licence of
// its own.
func (m module) licenses() ([]file, error) {
	look := map[string]bool{m.root: true}
	for at := range m.folders {
		for ; at != m.root; at = filepath.Dir(at) {
			if !strings.HasPrefix(at, m.root+string(filepath.Separator)) {
				return nil, fmt.Errorf("%s is not in %s", at, m.root)
			}
			look[at] = true
		}
	}
	var found []file
	for _, at := range slices.Sorted(maps.Keys(look)) {
		entries, err := os.ReadDir(at)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || !licenseName.MatchString(entry.Name()) {
				continue
			}
			path := filepath.Join(at, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			name, err := filepath.Rel(m.root, path)
			if err != nil {
				return nil, err
			}
			found = append(found, file{name: filepath.ToSlash(name), data: data})
		}
	}
	if len(found) == 0 {
		return nil, errors.New("no licence file: look at what it asks for before releasing it")
	}
	return found, nil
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
	return put(filepath.Join(out, name), data, 0o644)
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
	return put(filepath.Join(out, "SHA256SUMS"), lines.Bytes(), 0o644)
}
