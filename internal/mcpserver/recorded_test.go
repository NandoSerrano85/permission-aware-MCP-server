package mcpserver_test

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/recorded"
)

// Lines sent on stdio, well formed and not, before, during and after the handshake, in each
// version of the protocol. The answers are the Python server's, and so is what it logged.
func TestEveryLineIsAnsweredAsThePythonServerAnsweredIt(t *testing.T) {
	var file struct {
		Shared []recorded.Text
		Groups []struct {
			Name           string
			Lines, Answers []recorded.Text
			Logged         [][]string
		}
	}
	recorded.Load(t, "stdio.json", &file)
	if len(file.Groups) < 20 {
		t.Fatalf("%d sessions", len(file.Groups))
	}
	for _, session := range file.Groups {
		t.Run(session.Name, func(t *testing.T) {
			t.Parallel()
			server, r := build(t, "alice", nil)
			var lines []string
			for _, line := range session.Lines {
				lines = append(lines, line.In(t, file.Shared))
			}
			client := &turns{lines: lines}
			client.arrived.L = &client.mu
			if err := server.Serve(client, client); err != nil {
				t.Fatal(err)
			}
			got := client.answers
			var want []string
			for _, answer := range session.Answers {
				want = append(want, answer.In(t, file.Shared))
			}
			if len(got) != len(want) {
				t.Errorf("%d answers, and not %d", len(got), len(want))
			}
			// Calls run at the same time, so the order of the answers means nothing.
			for _, answer := range got {
				answer = recorded.Plain(answer)
				at := slices.IndexFunc(want, func(w string) bool { return recorded.SameJSON(answer, w) })
				if at < 0 {
					t.Errorf("the Python server did not answer %.400s", answer)
					continue
				}
				want = slices.Delete(want, at, at+1)
			}
			for _, answer := range want {
				t.Errorf("only the Python server answered %.400s", answer)
			}
			var logged []string
			for _, e := range r.entries(t) {
				logged = append(logged, recorded.Plain(fmt.Sprint([]string{e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail})))
			}
			var were []string
			for _, row := range session.Logged {
				were = append(were, fmt.Sprint(row))
			}
			slices.Sort(logged)
			slices.Sort(were)
			if !slices.Equal(logged, were) {
				t.Errorf("logged\n%s\nand the Python server\n%s", strings.Join(logged, "\n"), strings.Join(were, "\n"))
			}
		})
	}
}

// turns is a client that sends its next line once the calls in the last one are answered.
// Calls run at the same time as each other, so without this it would change from run to run
// which of them is one too many in a minute.
type turns struct {
	lines    []string
	now      string // what is left to send of the line under way
	mu       sync.Mutex
	arrived  sync.Cond
	answers  []string
	awaiting []string // the ids of the calls sent and not answered
}

// Any other id, and any id in a line with a number too long to read, is answered with null, or
// not at all.
var answered = regexp.MustCompile(`^(-?\d+|"[^\\]*")$`)

func tooLong(line string) bool {
	digits := 0
	for _, c := range line {
		if digits++; c < '0' || c > '9' {
			digits = 0
		}
		if digits > 4300 {
			return true
		}
	}
	return false
}

func idOf(line string) (id string, call bool) {
	var message struct {
		ID     json.RawMessage
		Method any
	}
	if json.Unmarshal([]byte(line), &message) != nil {
		return "", false
	}
	return string(message.ID), message.Method == "tools/call"
}

func (c *turns) Read(into []byte) (int, error) {
	if c.now == "" {
		c.mu.Lock()
		defer c.mu.Unlock()
		late := time.AfterFunc(30*time.Second, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.lines, c.awaiting = nil, nil // the comparison then says what is missing
			c.arrived.Broadcast()
		})
		defer late.Stop()
		for len(c.awaiting) > 0 {
			c.arrived.Wait()
		}
		if len(c.lines) == 0 {
			return 0, io.EOF
		}
		c.now, c.lines = c.lines[0]+"\n", c.lines[1:]
		for _, line := range strings.Split(c.now, "\n") {
			if id, call := idOf(line); call && answered.MatchString(id) && !tooLong(line) {
				c.awaiting = append(c.awaiting, id)
			}
		}
	}
	n := copy(into, c.now)
	c.now = c.now[n:]
	return n, nil
}

func (c *turns) Write(line []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	text := strings.TrimSuffix(string(line), "\n")
	c.answers = append(c.answers, text)
	if id, _ := idOf(text); slices.Contains(c.awaiting, id) {
		at := slices.Index(c.awaiting, id)
		c.awaiting = slices.Delete(c.awaiting, at, at+1)
		c.arrived.Broadcast()
	}
	return len(line), nil
}
