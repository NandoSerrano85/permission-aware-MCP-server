// Package repository holds tests of the repository itself: that its documents name only
// what exists, and that it holds no secret.
package repository

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"os/exec"
	"path"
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

// testsIn is every test a file declares, but for one that does nothing or begins by skipping
// itself. One in a comment is not declared.
func testsIn(t *testing.T, text string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "", text, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Recv != nil || !regexp.MustCompile(`^(Test|Fuzz)[A-Z]`).MatchString(function.Name.Name) ||
			len(function.Body.List) == 0 {
			continue
		}
		if first, ok := function.Body.List[0].(*ast.ExprStmt); ok {
			if call, ok := first.X.(*ast.CallExpr); ok {
				if of, ok := call.Fun.(*ast.SelectorExpr); ok && strings.HasPrefix(of.Sel.Name, "Skip") {
					continue
				}
			}
		}
		names = append(names, function.Name.Name)
	}
	return names
}

func TestATestThatProvesNothingIsNotEvidence(t *testing.T) {
	names := testsIn(t, `package x
func TestReal(t *testing.T) { t.Helper(); t.Error() }
func TestSkipped(t *testing.T) { t.Skip("later"); t.Error() }
func TestEmpty(t *testing.T) {}
// func TestInAComment(t *testing.T) { t.Error() }
/*
func TestInABlock(t *testing.T) { t.Error() }
*/
func (x X) TestMethod(t *testing.T) { t.Error() }
func FuzzReal(f *testing.F) { f.Add("") }
func helper() {}`)
	if !slices.Equal(names, []string{"TestReal", "FuzzReal"}) {
		t.Error(names)
	}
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

// cases are the ids of the eval cases.
func cases(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for line := range strings.Lines(read(t, "evals/golden.jsonl")) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var one struct{ ID string }
		if err := json.Unmarshal([]byte(line), &one); err != nil {
			t.Fatal(err)
		}
		found[one.ID] = true
	}
	return found
}

func TestEveryPieceOfEvidenceExists(t *testing.T) {
	cases := cases(t)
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
			if !strings.HasSuffix(path, "_test.go") || !slices.Contains(testsIn(t, read(t, path)), name) {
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

// TestEveryPieceOfEvidencePassed reads what "go test -json ./..." printed, where
// TICKET_MCP_TEST_RESULTS names it, as CI does. A test that was skipped there, for want of a
// database for example, proved nothing.
func TestEveryPieceOfEvidencePassed(t *testing.T) {
	path := os.Getenv("TICKET_MCP_TEST_RESULTS")
	if path == "" {
		t.Skip("TICKET_MCP_TEST_RESULTS is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	passed := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		var event struct{ Action, Package, Test string }
		if json.Unmarshal([]byte(line), &event) == nil && event.Action == "pass" {
			passed[event.Package+"::"+event.Test] = true
		}
	}
	for _, row := range controls(t) {
		for _, item := range row.Evidence {
			if path, name, is := strings.Cut(item, "::"); is &&
				!passed["github.com/NandoSerrano85/permission-aware-MCP-server/"+filepath.ToSlash(filepath.Dir(path))+"::"+name] {
				t.Errorf("%s: %s did not pass", row.ID, item)
			}
		}
	}
}

// The shapes of the keys this project could come to hold, and of the sites it could name.
var (
	aKey = regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}|sk-(?:proj-)?[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{20,}|` +
		`github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[abeoprs]-[0-9A-Za-z-]{10,}|` +
		`xapp-[0-9]-[0-9A-Za-z-]{10,}|ATATT[0-9A-Za-z_=-]{20,}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}|` +
		// A line of a PEM file can be written \n, as in JSON, and an encrypted key has lines of
		// its own before the key.
		`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s|\\+[nr]|(?:Proc-Type|DEK-Info): [\w,-]+)+[A-Za-z0-9+/=]{40,}`)
	aSite = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]*\.(?:service-?now\.com|atlassian\.net|zendesk\.com)\b`)
	// ServiceNow's own pages, which are nobody's instance.
	vendors = regexp.MustCompile(`(?i)^(?:www|docs|developer)\.servicenow\.com$`)
	// A setting of the example file with a value: nothing at all may follow the first "=",
	// but for the two that are no secret and say what to begin with.
	setting = regexp.MustCompile(`(?m)^[#\s]*(?:export\s+)?([A-Z][A-Z0-9_]*)[ \t]*=[ \t]*(\S.*)$`)

	// The made-up sites, and what is left of one that a test spells with an escape in it.
	madeUp = map[string]bool{"example": true, "dev00000": true, "other": true,
		"ple": true, "nple": true, "u0435xample": true, "2f": true, "00": true, "x00": true, "u0000": true}
	// The made-up Slack tokens say that they are.
	madeUpKey = regexp.MustCompile(`^xoxb-(test-token|secret-value)`)
)

func TestASecretAndASiteAreRecognised(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, key := range []string{"sk-ant-" + a(20), "sk-proj-" + a(40), "ghp_" + a(36), "gho_" + a(36), "github_pat_" + a(60),
		"AKIA" + strings.Repeat("A", 16), "AIza" + a(35), "xoxb-" + a(30), "xapp-1-" + a(30), "ATATT" + a(60),
		"eyJ" + a(20) + ".eyJ" + a(20) + "." + a(30), "-----BEGIN " + "PRIVATE KEY-----\n" + a(64),
		"-----BEGIN " + "PRIVATE KEY-----" + `\n` + a(64), "-----BEGIN RSA " + "PRIVATE KEY-----" + `\\n` + a(64),
		"-----BEGIN RSA " + "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\n" + a(64)} {
		if aKey.FindString("x = '"+key+"'") == "" {
			t.Errorf("%.12s... is not taken for a key", key)
		}
	}
	for _, site := range []string{"dev12345", "Acme", "acme-sandbox"} {
		for _, of := range []string{".service-now.com", ".servicenow.com", ".atlassian.net", ".zendesk.com"} {
			if aSite.FindString("https://"+site+of+"/x") == "" {
				t.Errorf("%s%s is not taken for a site", site, of)
			}
		}
	}
}

// valued are the settings of an example file that carry a value and should not.
func valued(text string) (names []string) {
	for _, match := range setting.FindAllStringSubmatch(text, -1) {
		if match[1] != "TICKET_MCP_USER" && match[1] != "TICKET_MCP_BACKEND" {
			names = append(names, match[1])
		}
	}
	return names
}

func TestAValueInTheExampleFileIsFound(t *testing.T) {
	for _, line := range []string{"JIRA_API_TOKEN=YWJjZA==", "JIRA_API_TOKEN==", "SLACK_SIGNING_SECRET=x", "TICKET_MCP_CIBA_CLIENT_SECRET=x",
		"TICKET_MCP_TRACKER_SECRET='x'", "TICKET_MCP_STATE_URL=postgresql://x", "export ZENDESK_CLIENT_SECRET=x", "#  JIRA_EMAIL = x", "\tANYTHING=1"} {
		if got := valued("TICKET_MCP_USER=alice\n" + line + "\nJIRA_CLOUD_ID=\n"); len(got) != 1 {
			t.Errorf("%s: %v", line, got)
		}
	}
	if got := valued("# Status=Transition\n# TICKET_MCP_BACKEND=jira (x)\nJIRA_EMAIL=\n\n# JIRA_CLOUD_ID=  \nNEXT=\n"); got != nil {
		t.Error(got)
	}
}

func TestNoSecretAndNoInstanceAddressIsTracked(t *testing.T) {
	files := tracked(t)
	if len(files) < 100 {
		t.Fatalf("%d files", len(files))
	}
	for _, path := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			continue // deleted here and not yet in git, or a link
		}
		for _, found := range aKey.FindAll(data, -1) {
			if !madeUpKey.Match(found) {
				t.Errorf("%s holds what looks like a key, %d characters long", path, len(found))
			}
		}
		for _, found := range aSite.FindAll(data, -1) {
			if name, _, _ := strings.Cut(string(found), "."); !madeUp[strings.ToLower(name)] && !vendors.Match(found) {
				t.Errorf("%s names what looks like a real site", path)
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
	for _, name := range valued(read(t, ".env.example")) {
		t.Errorf("the example file carries a value for %s", name)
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
	fenced = regexp.MustCompile("(?ms)^ *```.*?^ *```")
	// Each way to write a link: [x](y), [x](<y>), [x](y "title"), [x]: y, <a href="y">, <img src=y>.
	link = regexp.MustCompile(`\]\(\s*(?:<([^>]+)>|([^)\s]+))(?:\s+["'(][^)]*)?\s*\)|(?m:^ {0,3}\[[^\]]+\]:\s*<?([^>\s]+))|(?i:<(?:a|img)\b[^>]*?\b(?:href|src)\s*=\s*["']?([^"'\s>]+))`)
	// A link of the other kind, [x][y] or [y][], needs a line that says where y is.
	// Two numbers, as in [1][2], are two sources.
	reference = regexp.MustCompile(`\[[^\]]*[^\]\d][^\]]*\]\[([^\]]+)\]`)
	collapsed = regexp.MustCompile(`\[([^\]]+)\]\[\]`)
	code      = regexp.MustCompile("`[^`\n]*`")
	heading   = regexp.MustCompile(`(?m)^#+ +(.+?) *$`)
	dropped   = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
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

// here is this repository's own address for a file of its main branch, in each way to write it.
var here = regexp.MustCompile(`^(?i:https?://(?:www\.)?(?:github\.com/NandoSerrano85/permission-aware-MCP-server/(?:blob|tree|raw)|` +
	`raw\.githubusercontent\.com/NandoSerrano85/permission-aware-MCP-server))/(?:refs/heads/)?(?:main|HEAD)/`)

// broken says what is wrong with each link of a document. Files are as git has them: one that
// is only on this machine, or is there in another letter case, is not there for others.
func broken(document, text string, files []string, other func(path string) string) []string {
	text = fenced.ReplaceAllString(text, "")
	there := map[string]bool{".": true}
	for _, file := range files {
		for at := file; at != "." && !there[at]; at = path.Dir(at) {
			there[at] = true
		}
	}
	var wrong []string
	for _, match := range link.FindAllStringSubmatch(text, -1) {
		to, of := strings.Join(match[1:], ""), path.Dir(document)
		if own := here.FindString(to); own != "" {
			to, of = to[len(own):], "."
		} else if strings.Contains(to, ":") { // another site's
			continue
		}
		name, anchor, _ := strings.Cut(to, "#")
		target := document
		if name != "" {
			if spelled, err := url.PathUnescape(name); err == nil {
				name = spelled
			}
			target = path.Join(of, name)
		}
		if !there[target] {
			wrong = append(wrong, to+" is not there")
		} else if anchor != "" && target == document && !anchors(text)[anchor] ||
			anchor != "" && target != document && !anchors(other(target))[anchor] {
			wrong = append(wrong, to+" has no such heading")
		}
	}
	plain := code.ReplaceAllString(text, "")
	for _, match := range append(reference.FindAllStringSubmatch(plain, -1), collapsed.FindAllStringSubmatch(plain, -1)...) {
		if !strings.Contains(strings.ToLower(text), "\n["+strings.ToLower(match[1])+"]:") {
			wrong = append(wrong, match[0]+" is explained nowhere")
		}
	}
	return wrong
}

func TestEveryLinkInTheDocumentsLeadsSomewhere(t *testing.T) {
	files := tracked(t)
	for _, document := range documents(t) {
		for _, wrong := range broken(document, read(t, document), files, func(path string) string { return read(t, path) }) {
			t.Errorf("%s: %s", document, wrong)
		}
	}
}

func TestABrokenLinkIsFoundHoweverItIsWritten(t *testing.T) {
	files := []string{"README.md", "docs/A.md", "docs/a b.md"}
	check := func(line string) []string {
		return broken("docs/X.md", "# Top\n\n"+line+"\n", append(files, "docs/X.md"), func(string) string { return "# There\n" })
	}
	main := "https://github.com/NandoSerrano85/permission-aware-MCP-server/blob/main/"
	for _, line := range []string{"[x](A.md)", `[x](A.md "title")`, "[x](<a b.md>)", "[x](a%20b.md)", "[x][y]\n\n[y]: A.md", "[y][]\n\n[y]: A.md", `<a href="A.md">`, "<a href=A.md>", "[x](\nA.md)", `<img alt="p" src="../README.md">`,
		"[x](" + main + "docs/A.md#there)", "[x](#top)", "[x](../docs)", "[x](https://other.example/docs/NO.md)", "`a[b][c]`"} {
		if wrong := check(line); wrong != nil {
			t.Errorf("%s: %v", line, wrong)
		}
	}
	for _, line := range []string{"[x](NO.md)", `[x](NO.md "title")`, "[x](<n o.md>)", "[x][y]", "[x][y]\n\n[y]: NO.md", "[y][]", "[y][]\n\n[y]: NO.md", `<a href="NO.md">`, "<a href=NO.md>", "<a class=x href = 'NO.md'>", "[x](\nNO.md)",
		"[x](" + strings.Replace(main, "main", "HEAD", 1) + "NO.md)", "[x](" + strings.Replace(main, "github", "GitHub", 1) + "NO.md)",
		"[x](https://raw.githubusercontent.com/NandoSerrano85/permission-aware-MCP-server/main/docs/NO.md)", `<img alt="p" src="NO.png">`,
		"[x](" + main + "docs/NO.md)", "[x](#no)", "[x](A.md#no)", "[x](a.md)", "[x](../../README.md)"} {
		if wrong := check(line); len(wrong) != 1 {
			t.Errorf("%s: %v", line, wrong)
		}
	}
}

// A test, a case or a control that a document names proves something to whoever reads it, so
// it must exist.
func TestEveryTestCaseAndControlTheDocumentsNameExists(t *testing.T) {
	known := map[string]bool{}
	for id := range cases(t) {
		known[id] = true
	}
	for _, row := range controls(t) {
		known[row.ID] = true
	}
	for _, elsewhere := range []string{
		"C28", // for rules in Cedar, gone: see the top of controls.toml
		// The Zentik tracker's own tests, in its repository.
		"TestNamingAnIssueInAPullRequestTakesNothingFromItsAgent", "TestChangesRequestedReturnsTheIssueToAPersonOrTheQueue",
		"TestAnApproverDecidesOnlyWhereTheyCanLook", "TestAHiddenProjectAnswersLikeOneThatIsNotThere",
		"TestThroughTheMCPServerInjectedTextAtWorstMakesAProposalAPersonSees",
	} {
		known[elsewhere] = true
	}
	for _, file := range tracked(t) {
		if strings.HasSuffix(file, "_test.go") {
			for _, name := range testsIn(t, read(t, file)) {
				known[name] = true
			}
		}
	}
	named := regexp.MustCompile("`(?:eval:|[\\w./]+(?:\\.|::))?((?:Test|Fuzz)[A-Z]\\w+|(?:read|tools|write|inject|audit|limits|switch|page)-\\d+)`|\\b(C\\d\\d)\\b")
	for _, document := range documents(t) {
		if document == "CHANGELOG.md" { // it is of earlier versions, too
			continue
		}
		for _, match := range named.FindAllStringSubmatch(read(t, document), -1) {
			if name := match[1] + match[2]; !known[name] {
				t.Errorf("%s names %s, which does not exist", document, name)
			}
		}
	}
}

// Every conversation pays for the tool definitions and the instructions, in the model's context. Raise the limit on
// purpose, in the change that needs it.
func TestTheToolDefinitionsStaySmall(t *testing.T) {
	var tools any
	if err := json.Unmarshal([]byte(read(t, "docs/tool-list.json")), &tools); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	if size := len(compact); size > 3_100 {
		t.Errorf("%d characters of definitions and instructions", size)
	} else if size < 2_000 {
		t.Errorf("%d characters: is the list whole?", size)
	}
}

// The README counts the eval cases, and shows some of them in a table.
func TestTheNumbersOfEvalCasesAreRight(t *testing.T) {
	all := len(cases(t))
	text := read(t, "README.md")
	shown := len(regexp.MustCompile("(?m)^\\| \\d+ \\| `[a-z]+-\\d+`").FindAllString(text, -1))
	for _, count := range []struct {
		of   *regexp.Regexp
		want int
		in   string
	}{
		{regexp.MustCompile(`\b(\d+) (?:labelled )?scenarios`), all, text + read(t, "evals/README.md")},
		{regexp.MustCompile(`The other (\d+) cover`), all - shown, text},
	} {
		found := count.of.FindAllStringSubmatch(count.in, -1)
		if len(found) == 0 {
			t.Errorf("%s is nowhere", count.of)
		}
		for _, match := range found {
			if match[1] != fmt.Sprint(count.want) {
				t.Errorf("%q, and there are %d", match[0], count.want)
			}
		}
	}
}
