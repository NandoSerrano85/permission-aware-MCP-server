package jira_test

// The Jira adapter against a stand-in transport. The cases of recorded/vectors.json are what
// the Python server's adapter sends and reads: this one must do the same. The rest are what
// a list of requests cannot hold. None of it shows that a live site accepts these requests.

import (
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/jira"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
)

type vectors struct {
	Site     string            `json:"site"`
	Account  map[string]string `json:"account"`
	Settings []struct {
		Settings map[string]string `json:"settings"`
		Error    *string           `json:"error"`
	} `json:"settings"`
	Transitions []struct {
		Text   string            `json:"text"`
		Chosen map[string]string `json:"chosen"`
		Error  *string           `json:"error"`
	} `json:"transitions"`
	Cases []standin.Case `json:"cases"`
}

func load(t *testing.T) vectors {
	t.Helper()
	var v vectors
	standin.Load(t, "../../..", "jira", &v)
	return v
}

// build makes the adapter as the settings of a case say, over the usual ones.
func (v vectors) build(settings map[string]string, system *standin.System, clock func() float64) (*jira.Backend, error) {
	setting := func(name, usual string) string {
		if value, set := settings[name]; set {
			return value
		}
		return usual
	}
	transitions, err := jira.ParseTransitions(settings["transitions"])
	if err != nil {
		return nil, err
	}
	options := jira.Options{CloudID: settings["cloud_id"], Transitions: transitions, Clock: clock}
	if system != nil {
		options.Transport = system
	}
	return jira.New(setting("site", v.Site), setting("email", v.Account["email"]), setting("token", v.Account["token"]), options)
}

func TestItSendsAndReadsWhatThePythonAdapterDoes(t *testing.T) {
	v := load(t)
	if len(v.Cases) < 120 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			standin.Replay(t, c, func(system *standin.System, clock func() float64) (standin.Backend, error) {
				return v.build(c.Settings, system, clock)
			})
		})
	}
}

func TestItIsMadeFromTheSettingsThePythonAdapterIsMadeFrom(t *testing.T) {
	v := load(t)
	if len(v.Settings) < 20 {
		t.Fatalf("%d settings", len(v.Settings))
	}
	for _, c := range v.Settings {
		backend, err := v.build(c.Settings, nil, nil)
		switch {
		case c.Error == nil && err != nil:
			t.Errorf("%v: %v; Python makes one", c.Settings, err)
		case c.Error != nil && err == nil:
			t.Errorf("%v: made; Python says %q", c.Settings, *c.Error)
		case c.Error != nil && err.Error() != *c.Error:
			t.Errorf("%v: %q; Python says %q", c.Settings, err, *c.Error)
		}
		if backend != nil {
			_ = backend.Close()
		}
	}
}

func TestTransitionsAreNamedAsThePythonServerReadsThem(t *testing.T) {
	v := load(t)
	if len(v.Transitions) < 15 {
		t.Fatalf("%d texts", len(v.Transitions))
	}
	for _, c := range v.Transitions {
		chosen, err := jira.ParseTransitions(c.Text)
		if c.Error != nil {
			if err == nil || err.Error() != *c.Error {
				t.Errorf("%q: %v; Python says %q", c.Text, err, *c.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.Text, err)
			continue
		}
		standin.Same(t, chosen, c.Chosen)
	}
}
