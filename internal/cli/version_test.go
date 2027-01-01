package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

func TestTheProgramSaysWhichVersionItIs(t *testing.T) {
	t.Cleanup(func() { commit = "" })
	commit = "0123abcd"
	for _, asked := range []string{"version", "--version"} {
		var out, said bytes.Buffer
		app := &App{Stdout: &out, Stderr: &said, Getenv: func(string) string { return "" }}
		if code := app.Run([]string{asked}); code != exitOK || said.Len() > 0 {
			t.Errorf("%s: %d, %s", asked, code, said.String())
		}
		if !regexp.MustCompile(`^ticket-mcp ` + regexp.QuoteMeta(domain.Version) + ` \(0123abcd, go\S+.*, \w+/\w+\)\n$`).MatchString(out.String()) {
			t.Errorf("%s: %q", asked, out.String())
		}
	}
	for want, info := range map[string]debug.BuildInfo{
		"abc":            {Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "false"}}},
		"abc+changes":    {Settings: []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}, {Key: "vcs.revision", Value: "abc"}}},
		"v1.2.3":         {Main: debug.Module{Version: "v1.2.3"}},
		"commit unknown": {},
	} {
		if got := builtFrom(&info); got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
}

// Everybody in a container has the image's one account. Approvals logged under it would say
// nothing of who gave them, and the person who asked could give one.
func TestTheContainersOwnAccountIsNoOperator(t *testing.T) {
	_, env := stateFile(t)
	for _, c := range []struct{ name, image, says string }{
		{"nonroot", "1", "-e LOGNAME="},
		{"", "1", "-e LOGNAME="}, // whatever account the container was started with
		{" ", "", "is blank, or has spaces around it"},
		{"olive ", "1", "is blank, or has spaces around it"},
	} {
		env["LOGNAME"], env[imageVariable] = c.name, c.image
		for _, command := range [][]string{{"approve", "chg_x", "--yes"}, {"mode", "paused"}, {"auto-approve", "on"}} {
			if code, out, said := oversightApp(t, env, command...); code != exitError || !strings.Contains(said, c.says) || out != "" {
				t.Errorf("%+v, %v: %d, %s%s", c, command, code, out, said)
			}
		}
	}
	// Outside the image, somebody's account can have that name.
	env["LOGNAME"], env[imageVariable] = "nonroot", ""
	if code, _, said := oversightApp(t, env, "mode", "paused"); code != exitOK {
		t.Error(code, said)
	}
}

// The Dockerfile and the program agree on how a container is known.
func TestTheImageSaysThatItIsOne(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dockerfile), "ENV "+imageVariable+"=1\n") {
		t.Errorf("the image does not set %s", imageVariable)
	}
}

func TestAClientThatLeavesIsNoError(t *testing.T) {
	for _, c := range []struct {
		err    error
		system string
		left   bool
	}{
		{syscall.EPIPE, "linux", true},
		{&fs.PathError{Op: "write", Path: "|1", Err: syscall.Errno(109)}, "windows", true},
		{fmt.Errorf("writing: %w", syscall.Errno(232)), "windows", true},
		{syscall.Errno(109), "linux", false},
		{syscall.ENOSPC, "windows", false},
		{errors.New("other"), "windows", false},
		{nil, "windows", false},
	} {
		if got := clientLeft(c.err, c.system); got != c.left {
			t.Errorf("%v on %s: %v", c.err, c.system, got)
		}
	}
}
