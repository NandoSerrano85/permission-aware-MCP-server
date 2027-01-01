package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

func TestMain(m *testing.M) {
	if err := os.Chdir("../.."); err != nil { // the release is built from the top folder
		panic(err)
	}
	os.Exit(m.Run())
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

type variable struct {
	Name     string
	IsSecret bool
}

type registryEntry struct {
	Name, Description, Version string
	Packages                   []struct {
		RegistryType, Identifier, Version, RuntimeHint string
		Transport                                      struct{ Type string }
		RuntimeArguments                               []struct {
			Type, Name, Value string
			IsRequired        bool
			Variables         map[string]struct{ Format string }
		}
		PackageArguments     []struct{ Type, Value string }
		EnvironmentVariables []variable
	}
}

type bundleManifest struct {
	ManifestVersion string `json:"manifest_version"`
	Name            string
	Version         string
	Description     string
	Author          struct{ Name string }
	Server          struct {
		Type       string
		EntryPoint string `json:"entry_point"`
		Config     struct {
			Command string
			Args    []string
			Env     map[string]string
		} `json:"mcp_config"`
	}
	Tools      []struct{ Name string }
	UserConfig map[string]struct {
		Type, Title, Description string
		Sensitive                bool
	} `json:"user_config"`
	Compatibility struct{ Platforms []string }
}

func parsed[T any](t *testing.T, text string) T {
	t.Helper()
	var it T
	if err := json.Unmarshal([]byte(text), &it); err != nil {
		t.Fatal(err)
	}
	return it
}

var secrets = []string{"JIRA_API_TOKEN", "SERVICENOW_PASSWORD", "ZENDESK_CLIENT_SECRET", "ZENDESK_OAUTH_TOKEN"}

func TestEveryVersionIsTheSame(t *testing.T) {
	entry := parsed[registryEntry](t, read(t, "server.json"))
	bundle := parsed[bundleManifest](t, read(t, "manifest.json"))
	if entry.Version != domain.Version || bundle.Version != domain.Version {
		t.Errorf("server.json %s, manifest.json %s, the server %s", entry.Version, bundle.Version, domain.Version)
	}
	if !strings.HasSuffix(entry.Packages[0].Identifier, ":"+domain.Version) {
		t.Errorf("the registry names the image %s", entry.Packages[0].Identifier)
	}
}

func TestTheRegistryEntryIsForTheImage(t *testing.T) {
	entry := parsed[registryEntry](t, read(t, "server.json"))
	if len(entry.Packages) != 1 {
		t.Fatal("one package is expected")
	}
	p := entry.Packages[0]
	name, _, _ := strings.Cut(p.Identifier, ":")
	// The registry lets a repository publish only under its owner's name, as GitHub spells it.
	owner := regexp.MustCompile(`(?m)^module github\.com/([^/]+)/`).FindStringSubmatch(read(t, "go.mod"))
	if owner == nil || entry.Name != "io.github."+owner[1]+"/ticketmcp" {
		t.Errorf("%s is not a name that %v may publish under", entry.Name, owner)
	}
	if p.RegistryType != "oci" || p.Version != "" || p.RuntimeHint != "docker" || p.Transport.Type != "stdio" {
		t.Errorf("not an image that is run over stdio: %+v", p)
	}
	if name != strings.ToLower(name) || !strings.HasPrefix(name, "ghcr.io/nandoserrano85/") {
		t.Errorf("%s is no name for an image of this repository", name)
	}
	if !strings.Contains(read(t, ".github/workflows/release.yml"), "IMAGE: "+name+"\n") {
		t.Errorf("the release does not publish %s", name)
	}
	// The registry takes an image only if its label names the entry.
	dockerfile := read(t, "Dockerfile")
	if !strings.Contains(dockerfile, `LABEL io.modelcontextprotocol.server.name="`+entry.Name+"\"\n") {
		t.Errorf("the image is not labelled %s", entry.Name)
	}
	if len(entry.Description) > 100 {
		t.Error("the registry takes at most 100 characters for the description")
	}
	// Without a volume the audit log would go with the container, and no second one could
	// approve a change.
	folder := regexp.MustCompile(`(?m)^VOLUME (\S+)$`).FindStringSubmatch(dockerfile)
	state := regexp.MustCompile(`(?m)^ENV TICKET_MCP_STATE=(\S+)/`).FindStringSubmatch(dockerfile)
	if folder == nil || state == nil || folder[1] != state[1] {
		t.Fatalf("the state is in %v, the volume is %v", state, folder)
	}
	var mounts []string
	for _, argument := range p.RuntimeArguments {
		mounts = append(mounts, argument.Value)
	}
	if !slices.Equal(mounts, []string{"type=volume,source=ticket-mcp,target=" + folder[1], "type=bind,source={scope_file},target=/scopes.toml,readonly"}) ||
		p.RuntimeArguments[1].IsRequired || p.RuntimeArguments[1].Variables["scope_file"].Format != "filepath" {
		t.Errorf("the registry's entry mounts %v", p.RuntimeArguments)
	}
	if len(p.PackageArguments) != 1 || p.PackageArguments[0].Value != "serve" {
		t.Error("the server is not told to serve")
	}
}

// What the server reads only to refuse it.
var refused = []string{"TICKET_MCP_CEDAR_POLICIES", "TICKET_MCP_POLICY_ENGINE"}

// Every name of a setting in the program's own source, not in its tests.
func known(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for _, folder := range []string{"internal/cli", "internal/adapters"} {
		err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				for _, name := range regexp.MustCompile(`"([A-Z]+(?:_[A-Z]+)+)"`).FindAllStringSubmatch(read(t, path), -1) {
					found[name[1]] = true
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range refused {
		if !found[name] {
			t.Errorf("the server does not read %s any more", name)
		}
		delete(found, name)
	}
	return found
}

func TestEverySettingOfferedIsOneTheServerReads(t *testing.T) {
	known := known(t)
	var hidden []string
	for _, v := range parsed[registryEntry](t, read(t, "server.json")).Packages[0].EnvironmentVariables {
		if !known[v.Name] {
			t.Errorf("server.json offers %s, which the server does not read", v.Name)
		}
		if v.IsSecret {
			hidden = append(hidden, v.Name)
		}
	}
	if slices.Sort(hidden); !slices.Equal(hidden, secrets) {
		t.Errorf("server.json marks %v as secret", hidden)
	}
	bundle := parsed[bundleManifest](t, read(t, "manifest.json"))
	option := regexp.MustCompile(`^\$\{user_config\.(\w+)\}$`)
	hidden = nil
	asked := map[string]bool{}
	for name, value := range bundle.Server.Config.Env {
		if !known[name] {
			t.Errorf("manifest.json sets %s, which the server does not read", name)
		}
		from := option.FindStringSubmatch(value)
		if from == nil {
			t.Errorf("manifest.json sets %s to %s", name, value)
			continue
		}
		asked[from[1]] = true
		if _, there := bundle.UserConfig[from[1]]; !there {
			t.Errorf("manifest.json has no option %s", from[1])
		}
		if bundle.UserConfig[from[1]].Sensitive {
			hidden = append(hidden, name)
		}
	}
	if slices.Sort(hidden); !slices.Equal(hidden, secrets) {
		t.Errorf("manifest.json marks %v as sensitive", hidden)
	}
	for name, option := range bundle.UserConfig { // without any of these an app refuses the bundle
		if option.Type == "" || option.Title == "" || option.Description == "" {
			t.Errorf("manifest.json does not say what %s is: %+v", name, option)
		}
	}
	if len(asked) != len(bundle.UserConfig) {
		t.Errorf("manifest.json asks for options that it does not use: %d of %d are", len(asked), len(bundle.UserConfig))
	}
}

func TestTheBundleOfEachSystem(t *testing.T) {
	for platform, program := range map[string]string{"darwin": "server/ticket-mcp", "win32": "server/ticket-mcp.exe"} {
		made, err := manifestFor([]byte(read(t, "manifest.json")), platform, program)
		if err != nil {
			t.Fatal(err)
		}
		its := parsed[bundleManifest](t, string(made))
		if its.ManifestVersion != "0.3" || its.Name == "" || its.Description == "" || its.Author.Name == "" || its.Server.Type != "binary" {
			t.Errorf("incomplete: %+v", its)
		}
		if its.Server.EntryPoint != program || its.Server.Config.Command != "${__dirname}/"+program ||
			!slices.Equal(its.Server.Config.Args, []string{"serve"}) || !slices.Equal(its.Compatibility.Platforms, []string{platform}) {
			t.Errorf("%s: %+v, %v", platform, its.Server, its.Compatibility)
		}
		// Only what differs between the systems is changed.
		var before, after map[string]any
		if err := errors.Join(json.Unmarshal([]byte(read(t, "manifest.json")), &before), json.Unmarshal(made, &after)); err != nil {
			t.Fatal(err)
		}
		for _, its := range []map[string]any{before, after} {
			server := its["server"].(map[string]any)
			delete(its, "version")
			delete(its, "compatibility")
			delete(server, "entry_point")
			delete(server["mcp_config"].(map[string]any), "command")
		}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: the manifest is %v, and was %v", platform, after, before)
		}
		var tools, offered []string
		for _, tool := range its.Tools {
			tools = append(tools, tool.Name)
		}
		for _, tool := range parsed[struct{ Tools []struct{ Name string } }](t, read(t, "docs/tool-list.json")).Tools {
			offered = append(offered, tool.Name)
		}
		if !slices.Equal(tools, offered) || len(tools) == 0 {
			t.Errorf("the bundle names the tools %v, the server has %v", tools, offered)
		}
	}
	for _, broken := range []string{"{", "{}"} {
		if _, err := manifestFor([]byte(broken), "darwin", "x"); err == nil {
			t.Errorf("%s was taken for a manifest", broken)
		}
	}
}

func TestAProgramForBothProcessors(t *testing.T) {
	program := func(processor uint32, size int) []byte {
		made := binary.LittleEndian.AppendUint32(nil, 0xfeedfacf)
		made = binary.LittleEndian.AppendUint32(made, processor)
		made = binary.LittleEndian.AppendUint32(made, 3)
		return append(made, bytes.Repeat([]byte{byte(processor)}, size)...)
	}
	intel, apple := program(0x01000007, 20_000), program(0x0100000c, 5_000)
	both, err := universalBinary(intel, apple)
	if err != nil {
		t.Fatal(err)
	}
	var header struct{ Magic, Count uint32 }
	entries := make([]struct{ Processor, Subtype, Offset, Size, Align uint32 }, 2)
	from := bytes.NewReader(both)
	if err := binary.Read(from, binary.BigEndian, &header); err != nil {
		t.Fatal(err)
	}
	if err := binary.Read(from, binary.BigEndian, &entries); err != nil {
		t.Fatal(err)
	}
	if header.Magic != 0xcafebabe || header.Count != 2 {
		t.Errorf("%x", header)
	}
	for i, want := range [][]byte{intel, apple} {
		e := entries[i]
		if e.Processor != binary.LittleEndian.Uint32(want[4:]) || e.Subtype != 3 || e.Offset == 0 || e.Offset%(1<<e.Align) != 0 ||
			!bytes.Equal(both[e.Offset:e.Offset+e.Size], want) {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	if _, err := universalBinary(intel, []byte("#!/bin/sh\nexit 0\n")); err == nil {
		t.Error("a script was taken for a program")
	}
}

func TestArchivesKeepWhatAFileIsAndAreTheSameEachTime(t *testing.T) {
	date := time.Unix(1_800_000_000, 0).UTC()
	files := []file{{"ticket-mcp", []byte("program"), true}, {"LICENSE", []byte("text"), false}}
	want := map[string]fs.FileMode{"ticket-mcp": 0o755, "LICENSE": 0o644}
	for name, pack := range map[string]func([]file, time.Time) ([]byte, error){"tar": tarred, "zip": zipped} {
		one, err := pack(files, date)
		if err != nil {
			t.Fatal(err)
		}
		if two, err := pack(files, date); err != nil || !bytes.Equal(one, two) {
			t.Errorf("%s: two different archives of the same files (%v)", name, err)
		}
		got := map[string]fs.FileMode{}
		if name == "zip" {
			archive, err := zip.NewReader(bytes.NewReader(one), int64(len(one)))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range archive.File {
				if got[f.Name] = f.Mode().Perm(); !f.Modified.Equal(date) {
					t.Errorf("zip: dated %s", f.Modified)
				}
			}
		} else {
			packed, err := gzip.NewReader(bytes.NewReader(one))
			if err != nil {
				t.Fatal(err)
			}
			archive := tar.NewReader(packed)
			for {
				header, err := archive.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if got[header.Name] = header.FileInfo().Mode().Perm(); !header.ModTime.Equal(date) {
					t.Errorf("tar: dated %s", header.ModTime)
				}
			}
		}
		if len(got) != len(want) || got["ticket-mcp"] != want["ticket-mcp"] || got["LICENSE"] != want["LICENSE"] {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestAnSBOMSaysNothingOfTheMachine(t *testing.T) {
	made, err := withoutTheLister([]byte(`{"metadata": {"tools": [{"name": "lister", "version": "v1", "hashes": [{"alg": "MD5", "content": "x"}]}]},
		"components": [{"name": "a", "hashes": [{"alg": "SHA-256", "content": "its own"}], "licenses": "<b>"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if said := string(made); strings.Contains(said, "MD5") || !strings.Contains(said, `"lister"`) ||
		!strings.Contains(said, "its own") || !strings.Contains(said, "<b>") {
		t.Errorf("got %s", said)
	}
	for _, broken := range []string{"{", "{}"} {
		if _, err := withoutTheLister([]byte(broken)); err == nil {
			t.Errorf("%s was taken for an SBOM", broken)
		}
	}
}

func TestChecksumsAreAsTheToolReadsThem(t *testing.T) {
	folder := t.TempDir()
	for name, text := range map[string]string{"b": "", "a": "abc"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checksums(folder); err != nil {
		t.Fatal(err)
	}
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  b\n"
	if got := read(t, filepath.Join(folder, "SHA256SUMS")); got != want {
		t.Errorf("got %s", got)
	}
}

func TestAFolderWithSomethingInItIsRefused(t *testing.T) {
	folder := t.TempDir()
	if err := fresh(folder); err != nil {
		t.Errorf("an empty one: %v", err)
	}
	if err := fresh(filepath.Join(folder, "new", "one")); err != nil {
		t.Errorf("one that is not there: %v", err)
	}
	if err := fresh(folder); err == nil {
		t.Error("what was there would have been released")
	}
}

func TestEveryModuleComesWithItsLicence(t *testing.T) {
	version, err := toolchain()
	if err != nil {
		t.Fatal(err)
	}
	text, err := licenses(version)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"The Go standard library and runtime: LICENSE", "modernc.org/sqlite ", "github.com/jackc/pgx/v5 "} {
		if !strings.Contains(string(text), "\n"+name) {
			t.Errorf("no licence of %s", name)
		}
	}
	if !regexp.MustCompile(`(?m)^github\.com/go-jose/go-jose/v4 v\S+: json/LICENSE$`).Match(text) {
		t.Error("no licence of the part of go-jose that is Go's")
	}
	// The modules in this test are not all in the program, and the other way round. So ask
	// for those in the program, on the system that has the most.
	command := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", "./cmd/ticket-mcp")
	command.Env = append(os.Environ(), "GOOS=windows", "CGO_ENABLED=0")
	said, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, module := range strings.Fields(string(said)) {
		if !strings.Contains(string(text), "\n"+module+" v") {
			t.Errorf("no licence of %s", module)
		}
	}
}

func TestALicenceIsLookedForWhereItIs(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"LICENSE": "a", "part/inner/NOTICE.md": "b", "other/COPYING": "c", "part/code.go": "d"} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700), os.WriteFile(filepath.Join(root, name), []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	names := func(m module) []string {
		found, err := m.licenses()
		if err != nil {
			return []string{err.Error()}
		}
		var all []string
		for _, f := range found {
			all = append(all, f.name+" "+string(f.data))
		}
		return all
	}
	in := func(folder string) map[string]bool { return map[string]bool{filepath.Join(root, folder): true} }
	// A part that is not in the program asks for nothing.
	if got := names(module{root, in("part/inner")}); !slices.Equal(got, []string{"LICENSE a", "part/inner/NOTICE.md b"}) {
		t.Errorf("got %q", got)
	}
	if got := names(module{filepath.Join(root, "part"), in("part")}); len(got) != 1 || !strings.HasPrefix(got[0], "no licence file") {
		t.Errorf("a module without one passes: %q", got)
	}
}

func TestOnlyAVersionThatTheChangelogDescribesIsReleased(t *testing.T) {
	for changelog, want := range map[string]string{
		"# Changelog\n\n## Unreleased\n\n## 1.2.3\n\n- New.\n\n## 1.2.2\n": "",
		"# Changelog\n\n## 1.2.3\n\n- New.\n":                              "",
		"# Changelog\n\n## Unreleased\n\n- Newer.\n\n## 1.2.3\n\n- New.\n": "under Unreleased",
		"# Changelog\n\n## 1.2.2\n\n- Old.\n\n## 1.2.3\n\n- New.\n":        "newest section",
		"# Changelog\n\n## 1.2.3\n\n## 1.2.2\n\n- Old.\n":                  "newest section",
		"# Changelog\n": "no section",
	} {
		err := described(changelog, "1.2.3")
		if (want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", changelog, err)
		}
	}
	for _, tag := range []string{"", domain.Version, "v" + domain.Version + "-rc.1", "v" + domain.Version + "+build", "v0.0.1"} {
		if err := ready(tag); err == nil || strings.Contains(err.Error(), "CHANGELOG") {
			t.Errorf("%q: %v", tag, err)
		}
	}
}

func TestTheReadmeInAReleaseLinksToTheRepository(t *testing.T) {
	got := string(withWholeLinks([]byte("[a](docs/a.md#b) ![p](docs/p.png) [c](#here) [d](https://x.example/y) [e](LICENSE)")))
	at := "https://github.com/NandoSerrano85/permission-aware-MCP-server"
	want := "[a](" + at + "/blob/v" + domain.Version + "/docs/a.md#b) ![p](" + at + "/raw/v" + domain.Version + "/docs/p.png) [c](#here) [d](https://x.example/y) [e](LICENSE)"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestAProgramMadeOtherwiseIsRefused(t *testing.T) {
	its := func(goVersion string, more ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{GoVersion: goVersion, Settings: append([]debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "arm64"},
			{Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"}}, more...)}
	}
	on, level := target{"linux", "arm64"}, debug.BuildSetting{Key: "GOARM64", Value: "v8.0"}
	if err := madeAs(its("go9", level), on, "go9"); err != nil {
		t.Error(err)
	}
	for name, one := range map[string]*debug.BuildInfo{
		"another Go":           its("go8", level),
		"no level":             its("go9"),
		"another level":        its("go9", debug.BuildSetting{Key: "GOARM64", Value: "v9.0"}),
		"something of a clone": its("go9", level, debug.BuildSetting{Key: "vcs.revision", Value: "x"}),
	} {
		if err := madeAs(one, on, "go9"); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if err := madeAs(its("go9", level), target{"darwin", "arm64"}, "go9"); err == nil {
		t.Error("another system: taken")
	}
}

// What this machine has set must not be in what is built. Go itself writes down how.
func TestNothingOfTheMachineIsBuiltIn(t *testing.T) {
	if testing.Short() {
		t.Skip("it builds the server")
	}
	for name, value := range map[string]string{"GOFLAGS": "-tags=testserver", "GOAMD64": "v3", "GOARM64": "v9.0", "CGO_ENABLED": "1", "GOOS": "plan9",
		"GOEXPERIMENT": "nosuch", "GOFIPS140": "latest", "GOENV": filepath.Join(t.TempDir(), "none")} {
		t.Setenv(name, value)
	}
	version, err := toolchain()
	if err != nil {
		t.Fatal(err)
	}
	for _, t2 := range []target{{"linux", "amd64"}, {"darwin", "arm64"}} {
		path := filepath.Join(t.TempDir(), "program")
		if err := compile(t2, version, "0123abcd", path); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(read(t, path), "0123abcd") {
			t.Errorf("%v: the program does not hold its commit", t2)
		}
		if got, err := runsOn([]byte(read(t, path))); err != nil || got != t2.system+"/"+t2.processor {
			t.Errorf("%v: it runs on %s (%v)", t2, got, err)
		}
	}
}
