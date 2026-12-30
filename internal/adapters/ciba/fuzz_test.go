package ciba_test

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
)

var refusalText = regexp.MustCompile(
	`\Athe authorization server (answered \d+ \(([a-z_]{1,64}|no error code)\)|sent no ID token)\z`)

// Whatever a provider answers, a push is approved only by a 200 with an ID token in it, and
// an error holds a status and an error code and nothing else of the answer.
func FuzzWhatAProviderAnswers(f *testing.F) {
	for _, body := range []string{`{"id_token":"x"}`, `{"id_token":7}`, `{"error":"authorization_pending"}`,
		`{"error":"access_denied"}`, `{"error":"slow_down","error_description":"secret"}`, `{"error":"A B"}`, `[]`, ``, "\xff",
		`{"auth_req_id":"r","expires_in":300,"interval":5}`, `{"auth_req_id":"r","expires_in":1e9,"interval":-1}`,
		`{"auth_req_id":"r","expires_in":` + strings.Repeat("9", 400) + `,"interval":` + strings.Repeat("9", 400) + `}`} {
		for _, status := range []int{200, 201, 400, 429, 500} {
			f.Add(status, body)
		}
	}
	f.Fuzz(func(t *testing.T, status int, body string) {
		if status < 200 || status > 599 {
			return
		}
		client := against(t, func(*http.Request) (*http.Response, error) {
			return answer(status, strings.NewReader(body)), nil
		})
		known := func(err error) {
			var refused *ciba.Error
			if !errors.As(err, &refused) || !refusalText.MatchString(err.Error()) {
				t.Errorf("%d %q: %v", status, body, err)
			}
		}
		started, err := client.Start("carol", "x", 300, nil)
		if err != nil {
			known(err)
		} else if status != 200 || !(started.Interval >= 1) || math.IsNaN(started.ExpiresIn) {
			t.Errorf("%d %q: started %+v", status, body, started)
		}
		polled, err := client.Poll("r")
		if err != nil {
			known(err)
			return
		}
		if polled.Status != ciba.Approved {
			if status == 200 || polled.IDToken != "" {
				t.Errorf("%d %q: %+v", status, body, polled)
			}
			return
		}
		var said map[string]any
		if status != 200 || json.Unmarshal([]byte(body), &said) != nil {
			t.Errorf("%d %q: approved", status, body)
		} else if _, isText := said["id_token"].(string); !isText {
			t.Errorf("%d %q: approved without an ID token", status, body)
		}
	})
}
