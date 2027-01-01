package zendesk_test

// The Zendesk adapter against a stand-in transport. The cases of recorded/vectors.json are
// what the Python server's adapter sends and reads: this one must do the same. The rest are
// what a list of requests cannot hold. None of it shows that a live account accepts these
// requests.

import (
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zendesk"
)

type vectors struct {
	URL      string `json:"url"`
	Token    string `json:"token"`
	Settings []struct {
		Settings map[string]string `json:"settings"`
		Error    *string           `json:"error"`
	} `json:"settings"`
	ArticleText []struct {
		Body string `json:"body"`
		Text string `json:"text"`
	} `json:"article_text"`
	Cases []standin.Case `json:"cases"`
}

func load(t *testing.T) vectors {
	t.Helper()
	var v vectors
	standin.Load(t, "../../..", "zendesk", &v)
	return v
}

// build makes the adapter as the settings of a case say, over the usual ones.
func (v vectors) build(settings map[string]string, system *standin.System, clock func() float64) (*zendesk.Backend, error) {
	setting := func(name, usual string) string {
		if value, set := settings[name]; set {
			return value
		}
		return usual
	}
	options := zendesk.Options{ClientID: settings["client_id"], ClientSecret: settings["client_secret"], Clock: clock}
	if system != nil {
		options.Transport = system
	}
	return zendesk.New(setting("url", v.URL), setting("token", v.Token), options)
}

func TestItSendsAndReadsWhatThePythonAdapterDoes(t *testing.T) {
	v := load(t)
	if len(v.Cases) < 115 {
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
	if len(v.Settings) < 17 {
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

func TestAnArticleReadsAsItDoesInThePythonServer(t *testing.T) {
	v := load(t)
	if len(v.ArticleText) < 17 {
		t.Fatalf("%d bodies", len(v.ArticleText))
	}
	for _, c := range v.ArticleText {
		if got := zendesk.ArticleText(c.Body); got != c.Text {
			t.Errorf("%q reads %q; in Python, %q", c.Body, got, c.Text)
		}
	}
}
