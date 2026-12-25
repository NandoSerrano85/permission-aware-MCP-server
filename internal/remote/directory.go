package remote

import (
	"sync"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// directory makes the service for whoever sent a request. A user keeps one session for as
// long as the server runs, so the audit log ties their calls together.
type directory struct {
	base service.Config // everything but the user
	// backendFor, when set, is the ticketing system as a user's own account.
	backendFor func(user string) ports.TicketBackend

	mu       sync.Mutex
	sessions map[string]string // by user
}

// unmapped begins the name of a token's user when its subject is nobody's in the scope file.
const unmapped = "unmapped:"

// user is who a token is for. For one that is nobody's it is a name that no user can have:
// every check refuses it, and every refusal is still audited.
func (d *directory) user(t token) (name string, unmarked bool) {
	user, found := d.base.Policy.UserForSubject(t.subject)
	switch {
	case !found:
		return unmapped + domain.Truncate(t.subject, 64), false
	case t.machine && !d.base.Policy.IsService(user):
		return "unmarked-service:" + user, true
	}
	return user, false
}

// service is the user's service for one request, whose token limits what it may do.
func (d *directory) service(user string, t token) *service.Service {
	config := d.base
	config.User = user
	if d.backendFor != nil {
		config.Backend, config.Account = d.backendFor(user), "user:"+user
	}
	config.TokenCheck = func(tool string) string {
		switch {
		case tool == domain.WriteTool && !t.has(WriteScope):
			return "the access token lacks the " + WriteScope + " scope"
		case !t.has(ReadScope):
			return "the access token lacks the " + ReadScope + " scope"
		}
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	config.Session = d.sessions[user]
	made := service.New(config) // with a session of its own when the user has none yet
	d.sessions[user] = made.Session
	return made
}
