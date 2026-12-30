package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
)

const (
	// Keys are trusted this long after they were fetched. A key its issuer withdraws, as
	// after a leak, is refused once they are fetched again.
	keysLast = 5 * time.Minute
	// A token that names an unknown key has the keys fetched again, but not sooner than
	// this after the last time: anyone can send tokens that name made-up keys.
	fetchAgain = 30 * time.Second
	// And after a fetch that failed, not sooner than this.
	fetchFailed  = 5 * time.Second
	fetchTimeout = 10 * time.Second
	longestKeys  = 1 << 20
)

// client fetches the issuer's keys. It follows no redirect: the keys decide who may sign
// in, so they come from the address that was configured and no other.
var client = &http.Client{
	Timeout:       fetchTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Key is a public key as its issuer published it.
type Key struct {
	Public any
	// Algorithm is the only one the key is for, when its issuer says (RFC 7517, section 4.4).
	Algorithm string
}

// Keys are the keys an issuer publishes, fetched when needed.
type Keys struct {
	url string
	now func() time.Time

	fetching sync.Mutex // held while fetching, so that tokens that need the same keys wait for one fetch

	mu      sync.Mutex // guards what follows; never held while fetching
	keys    map[string]Key
	fetched time.Time // when they came
	tried   time.Time // when they were last asked for
	failure error     // what came of that
}

// NewKeys makes Keys. now tells the time, time.Now but in a test.
func NewKeys(url string, now func() time.Time) *Keys { return &Keys{url: url, now: now} }

// look returns the key if it is at hand, and otherwise whether to fetch.
func (k *Keys) look(kid string) (key Key, fetch bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	current := k.keys != nil && now.Sub(k.fetched) < keysLast
	if current {
		if key, found := k.keys[kid]; found {
			return key, false, nil
		}
	}
	switch waited := now.Sub(k.tried); {
	case k.failure != nil && waited < fetchFailed:
		return Key{}, false, k.failure
	case k.failure == nil && current && waited < fetchAgain:
		return Key{}, false, errors.New("the issuer has no such key")
	}
	return Key{}, true, nil
}

// Find returns the public key with this id.
func (k *Keys) Find(kid string) (Key, error) {
	key, fetch, err := k.look(kid)
	if !fetch {
		return key, err
	}
	k.fetching.Lock()
	defer k.fetching.Unlock()
	// Another token may have had them fetched while this one waited.
	if key, fetch, err = k.look(kid); !fetch {
		return key, err
	}
	keys, err := fetchKeys(k.url)
	k.mu.Lock()
	k.tried, k.failure = k.now(), err
	if err == nil {
		k.keys, k.fetched = keys, k.tried
	}
	k.mu.Unlock()
	if err != nil {
		return Key{}, err
	}
	if key, found := keys[kid]; found {
		return key, nil
	}
	return Key{}, errors.New("the issuer has no such key")
}

func fetchKeys(url string) (map[string]Key, error) {
	response, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("cannot fetch the issuer's keys: %s", httpcall.Kind(err)) // its text holds the address
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cannot fetch the issuer's keys: status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, longestKeys+1))
	if err != nil {
		return nil, fmt.Errorf("cannot fetch the issuer's keys: %s", httpcall.Kind(err)) // its text holds the address
	}
	if len(body) > longestKeys {
		return nil, errors.New("the issuer's keys are too long")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("the issuer's keys are not a JSON key set")
	}
	keys := map[string]Key{}
	for _, raw := range set.Keys {
		var key jose.JSONWebKey
		// One of a kind that is not known here does not spoil the others.
		if key.UnmarshalJSON(raw) != nil || !key.Valid() || !key.IsPublic() {
			continue
		}
		if key.KeyID == "" || (key.Use != "" && key.Use != "sig") {
			continue
		}
		if _, twice := keys[key.KeyID]; !twice { // the first of an id counts, as in Python
			keys[key.KeyID] = Key{Public: key.Key, Algorithm: key.Algorithm}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the issuer's key set has no signing key")
	}
	return keys, nil
}
