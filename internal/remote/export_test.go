package remote

import "errors"

// Identity is whose a stand-in token is, as the check of a real one would report it.
type Identity struct {
	Subject string
	Scopes  []string
	Client  string
	Machine bool
}

// StandIn makes the approval page take each of these texts for a token, and no other. It
// is for replaying what the Python server's page answered, whose tokens were stand-ins too.
func (h *Handler) StandIn(tokens map[string]Identity) {
	h.page.verify = func(text string) (token, error) {
		known, found := tokens[text]
		if !found {
			return token{}, errors.New("not a stand-in token")
		}
		return token{subject: known.Subject, scopes: known.Scopes, client: known.Client, machine: known.Machine}, nil
	}
}

// Parts of the page that have tests of their own.
var (
	QueryOf     = queryOf
	WholeNumber = wholeNumber
	BearerOf    = bearerOf
)
