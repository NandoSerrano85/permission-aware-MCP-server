// Package repository holds tests of the repository itself: that its documents name only
// what exists, and that it holds no secret.
package repository

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

const root = "../.."

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// tracked is every file that git follows.
func tracked(t *testing.T) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Skip("this is not a checkout")
	}
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

var testFunction = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(\w+ \*testing\.[TF]\)`)

func testsIn(text string) []string {
	var names []string
	for _, match := range testFunction.FindAllStringSubmatch(text, -1) {
		names = append(names, match[1])
	}
	return names
}

type control struct {
	ID, Threat, Control string
	MCP                 []string `toml:"owasp_mcp"`
	ASI                 []string `toml:"owasp_asi"`
	CoSAI               []string `toml:"cosai"`
	Evidence            []string
}

func controls(t *testing.T) []control {
	t.Helper()
	var matrix struct{ Control []control }
	if _, err := toml.Decode(read(t, "docs/controls.toml"), &matrix); err != nil {
		t.Fatal(err)
	}
	if len(matrix.Control) < 35 {
		t.Fatalf("%d controls", len(matrix.Control))
	}
	return matrix.Control
}

func TestEveryControlIsCompleteAndNumberedOnce(t *testing.T) {
	last := ""
	for _, row := range controls(t) {
		if row.ID <= last || !regexp.MustCompile(`^C\d\d$`).MatchString(row.ID) {
			t.Errorf("%s comes after %s", row.ID, last)
		}
		last = row.ID
		if strings.TrimSpace(row.Threat) == "" || strings.TrimSpace(row.Control) == "" || len(row.Evidence) == 0 {
			t.Errorf("%s is not complete", row.ID)
		}
		for _, of := range []struct {
			references []string
			shape      string
		}{
			{row.MCP, `^MCP(0[1-9]|10)$`}, {row.ASI, `^ASI(0[1-9]|10)$`}, {row.CoSAI, `^T([1-9]|1[0-2])$`},
		} {
			for _, reference := range of.references {
				if !regexp.MustCompile(of.shape).MatchString(reference) {
					t.Errorf("%s names %s", row.ID, reference)
				}
			}
		}
	}
}

func TestEveryPieceOfEvidenceExists(t *testing.T) {
	cases := map[string]bool{}
	for line := range strings.Lines(read(t, "evals/golden.jsonl")) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var one struct{ ID string }
		if err := json.Unmarshal([]byte(line), &one); err != nil {
			t.Fatal(err)
		}
		cases[one.ID] = true
	}
	used := map[string]bool{}
	for _, row := range controls(t) {
		for _, item := range row.Evidence {
			if id, is := strings.CutPrefix(item, "eval:"); is {
				if !cases[id] {
					t.Errorf("%s: no case %s", row.ID, id)
				}
				category, _, _ := strings.Cut(id, "-")
				used[category] = true
				continue
			}
			path, name, _ := strings.Cut(item, "::")
			if !strings.HasSuffix(path, "_test.go") || !slices.Contains(testsIn(read(t, path)), name) {
				t.Errorf("%s: no test %s", row.ID, item)
			}
		}
	}
	for _, category := range []string{"read", "tools", "write", "inject", "audit", "limits", "switch", "page"} {
		if !used[category] {
			t.Errorf("no control rests on a %s case", category)
		}
	}
}

func TestNoSecretAndNoInstanceAddressIsTracked(t *testing.T) {
	key := regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}`)
	instance := regexp.MustCompile(`\bdev\d{4,}\.service-now\.com`)
	files := tracked(t)
	if len(files) < 100 {
		t.Fatalf("%d files", len(files))
	}
	for _, path := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			continue // deleted here and not yet in git, or a link
		}
		if found := key.Find(data); found != nil {
			t.Errorf("%s holds what looks like a key, %d characters long", path, len(found))
		}
		for _, found := range instance.FindAll(data, -1) {
			if string(found) != "dev00000.service-now.com" {
				t.Errorf("%s names what looks like a real instance", path)
			}
		}
		if name := filepath.Base(path); name == ".env" || strings.HasPrefix(path, "state/") || strings.HasSuffix(name, ".sqlite") {
			t.Errorf("%s is tracked", path)
		}
	}
	ignored := strings.Split(read(t, ".gitignore"), "\n")
	for _, entry := range []string{".env", "state/"} {
		if !slices.Contains(ignored, entry) {
			t.Errorf(".gitignore does not have %s", entry)
		}
	}
	for line := range strings.Lines(read(t, ".env.example")) {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "SERVICENOW_") && !strings.HasSuffix(line, "=") {
			t.Error("the example file carries a value")
		}
	}
}

// documents are what people read, in which a link or a test's name must be right.
func documents(t *testing.T) []string {
	var found []string
	for _, path := range tracked(t) {
		if strings.HasSuffix(path, ".md") {
			found = append(found, path)
		}
	}
	return found
}

var (
	fenced  = regexp.MustCompile("(?ms)^ *```.*?^ *```")
	link    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading = regexp.MustCompile(`(?m)^#+ +(.+?) *$`)
	dropped = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
)

// anchors are the names GitHub gives a document's headings.
func anchors(text string) map[string]bool {
	found := map[string]bool{}
	for _, match := range heading.FindAllStringSubmatch(fenced.ReplaceAllString(text, ""), -1) {
		name := strings.ReplaceAll(dropped.ReplaceAllString(strings.ToLower(match[1]), ""), " ", "-")
		for i, first := 1, name; found[name]; i++ {
			name = fmt.Sprintf("%s-%d", first, i)
		}
		found[name] = true
	}
	return found
}

func TestEveryLinkInTheDocumentsLeadsSomewhere(t *testing.T) {
	for _, document := range documents(t) {
		text := read(t, document)
		for _, match := range link.FindAllStringSubmatch(fenced.ReplaceAllString(text, ""), -1) {
			if strings.Contains(match[1], ":") { // another site's
				continue
			}
			path, anchor, _ := strings.Cut(match[1], "#")
			target := document
			if path != "" {
				target = filepath.ToSlash(filepath.Join(filepath.Dir(document), path))
			}
			if _, err := os.Stat(filepath.Join(root, target)); err != nil {
				t.Errorf("%s links to %s, which is not there", document, match[1])
			} else if anchor != "" && !anchors(read(t, target))[anchor] {
				t.Errorf("%s links to %s, which has no such heading", document, match[1])
			}
		}
	}
}

// A test that the README names proves something to whoever reads it, so it must exist.
func TestEveryTestTheReadmeNamesExists(t *testing.T) {
	known := map[string]bool{}
	for _, path := range tracked(t) {
		if strings.HasSuffix(path, "_test.go") {
			for _, name := range testsIn(read(t, path)) {
				known[name] = true
			}
		}
	}
	for _, document := range []string{"README.md", "docs/REFERENCE.md"} {
		names := regexp.MustCompile("`((?:Test|Fuzz)[A-Z]\\w+)`").FindAllStringSubmatch(read(t, document), -1)
		for _, match := range names {
			if !known[match[1]] {
				t.Errorf("%s names %s, which is not a test", document, match[1])
			}
		}
	}
}
