// Package mcpserver is the MCP server: four tools over the service.
//
// A refused call is a tool result with isError true: the specification's channel for
// errors a model can read and act on. Everything sent here is read by a model and takes up
// its context window, so results are one copy of compact JSON and a user is only shown the
// tools they may call.
package mcpserver

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// Version is the server's version.
const Version = domain.Version

// The list depends on the user, so a shared cache must not keep it. Scopes are read once
// at startup, so it cannot change while the server runs.
const toolListTTL = 5 * 60 * 1000

// Server answers one user's calls.
type Server struct {
	Service    *service.Service
	Log        *slog.Logger
	MaxMessage int // in bytes; DefaultMaxMessage when it is 0
}

// in is the same server for one request, in the trace of ctx.
func (s *Server) in(ctx context.Context) *Server {
	same := *s
	same.Service = s.Service.In(ctx)
	return &same
}

// call runs one tool and returns the text of the result and whether it is an error.
func (s *Server) call(name string, arguments domain.Object) (result string, isError bool) {
	defer func() {
		if crash := recover(); crash != nil {
			result, isError = s.crashed(name, arguments, crash), true
		}
	}()
	object, err := s.dispatch(name, arguments)
	var refused refusal
	var denied service.Denied
	switch {
	case err == nil:
		return domain.Result.Encode(object), false
	case errors.As(err, &refused):
		return string(refused), true
	case errors.As(err, &denied):
		return "Error executing tool " + name + ": " + string(denied), true
	}
	return s.crashed(name, arguments, err), true
}

// crashed audits a call that failed unexpectedly. The cause stays in the server's log,
// which comes second: a client that does not read it could hold the audit entry up.
func (s *Server) crashed(name string, arguments domain.Object, cause any) string {
	err := s.Service.RecordCrash(name, arguments)
	s.Log.Error("tool raised an unexpected error", "tool", service.ToolName(name), "error", cause)
	if err != nil {
		s.Log.Error("could not audit the failed call", "error", err)
	}
	// The caller chose the name: an unknown one never reaches here, as it is refused first.
	return "Error executing tool " + service.ToolName(name)
}

// malformed audits a tool call that was answered with a protocol error. name and arguments
// are what was sent, whatever that is. The error's message never holds anything of it.
func (s *Server) malformed(name, arguments any, fault domain.Object) {
	tool, isText := name.(string)
	if !isText {
		tool = service.Unnamed
	}
	object, _ := arguments.(domain.Object)
	message, _ := fault.Get("message")
	if err := s.Service.RejectMalformed(tool, object, message.(string)); err != nil {
		s.Log.Error("could not audit the refused call", "error", err) // it is refused all the same
	}
}

// refusal is a refusal whose text is the whole result, with no tool name before it.
type refusal string

func (r refusal) Error() string { return string(r) }

// unfit refuses a call that never reached a tool: an unknown tool, or arguments that do
// not fit it. It counts against the rate limit and is audited like any other refusal.
func (s *Server) unfit(name string, arguments domain.Object, reason, said string) error {
	atGate, err := s.Service.Reject(name, arguments, reason)
	var denied service.Denied
	if !errors.As(err, &denied) {
		return err
	}
	if _, known := s.parameters(name); atGate || !known {
		return refusal(denied) // the rate limit or the user's scope refused it first
	}
	return service.Denied(said)
}

func (s *Server) dispatch(name string, arguments domain.Object) (domain.Object, error) {
	params, known := s.parameters(name)
	if !known {
		return nil, s.unfit(name, arguments, "unknown tool", "")
	}
	got, problems := convert(params, arguments)
	if len(problems) > 0 {
		// Field names only: the values are the caller's data.
		fields := make([]string, len(problems))
		for i, problem := range problems {
			fields[i] = problem.field
		}
		slices.Sort(fields)
		reason := "arguments do not fit the tool: " + strings.Join(fields, ", ")
		return nil, s.unfit(name, arguments, reason, explain(name, problems))
	}
	if s.tracker() {
		return s.trackerCall(name, got)
	}
	switch name {
	case domain.SearchTickets:
		return s.Service.SearchTickets(got.text("text"), got.numbers["limit"], got.texts["cursor"])
	case domain.GetTicket:
		return s.Service.GetTicket(got.text("number"))
	case domain.SearchKnowledge:
		return s.Service.SearchKnowledge(got.text("text"), got.numbers["limit"])
	}
	return s.update(got)
}

func (s *Server) update(got values) (domain.Object, error) {
	number, changeID, token := got.texts["number"], got.texts["change_id"], got.texts["approval_token"]
	refuse := func(arguments domain.Object, reason string) error {
		_, err := s.Service.Reject(domain.WriteTool, arguments, reason)
		return err
	}
	if got.text("mode") == "dry_run" {
		if number == nil {
			return nil, refuse(domain.Object{
				{Key: "mode", Value: "dry_run"},
				{Key: "work_note", Value: got.texts["work_note"]},
				{Key: "state", Value: got.texts["state"]},
			}, "a dry run needs a ticket number")
		}
		return s.Service.PreviewChange(*number, got.texts["work_note"], got.texts["state"])
	}
	if changeID == nil || (token == nil && !s.Service.ReleasesByPush()) {
		return nil, refuse(domain.Object{{Key: "mode", Value: "commit"}, {Key: "change_id", Value: changeID}},
			"a commit needs change_id and approval_token")
	}
	given := "" // none, which commits a change that a push released and no other
	if token != nil {
		given = *token
	}
	return s.Service.CommitChange(*changeID, given)
}

// visible is the tools the user may call, in the order they are published. Hiding a tool
// is not the control: a call to one still reaches the service, which refuses it.
func (s *Server) visible() ([]any, error) {
	tools := []any{}
	for _, tool := range s.definitions() {
		name, _ := tool.Get("name")
		may, err := s.Service.MayUse(name.(string))
		if err != nil {
			return nil, err
		}
		if may {
			tools = append(tools, tool)
		}
	}
	return tools, nil
}
