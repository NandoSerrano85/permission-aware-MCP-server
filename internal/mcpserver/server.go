// Package mcpserver is the MCP server: four tools over the service.
//
// A refused call is a tool result with isError true: the specification's channel for
// errors a model can read and act on. Everything sent here is read by a model and takes up
// its context window, so results are one copy of compact JSON and a user is only shown the
// tools they may call.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// Version is the server's version, the same as the Python server's.
const Version = "0.3.0"

// The list depends on the user, so a shared cache must not keep it. Scopes are read once
// at startup, so it cannot change while the server runs.
const toolListTTL = 5 * 60 * 1000

// Server answers one user's calls.
type Server struct {
	Service *service.Service
	Log     *slog.Logger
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

// crashed audits a call that failed unexpectedly. The cause stays in the server's log.
func (s *Server) crashed(name string, arguments domain.Object, cause any) string {
	s.Log.Error("tool raised an unexpected error", "tool", service.ToolName(name), "error", cause)
	if err := s.Service.RecordCrash(name, arguments); err != nil {
		s.Log.Error("could not audit the failed call", "error", err)
	}
	// The caller chose the name: an unknown one never reaches here, as it is refused first.
	return "Error executing tool " + service.ToolName(name)
}

// refusal is a refusal whose text is the whole result, with no tool name before it.
type refusal string

func (r refusal) Error() string { return string(r) }

// unfit refuses a call that never reached a tool: an unknown tool, or arguments that do
// not fit it. It counts against the rate limit and is audited like any other refusal.
func (s *Server) unfit(name string, arguments domain.Object, reason string) error {
	atGate, err := s.Service.Reject(name, arguments, reason)
	var denied service.Denied
	if !errors.As(err, &denied) {
		return err
	}
	if atGate || parameters[name] == nil {
		return refusal(denied) // the rate limit or the user's scope refused it first
	}
	// The Python server answers with its validation library's own text here, which no
	// port can copy. Like it, this says that validation failed, and names the fields but
	// never the values.
	return service.Denied("validation error: " + reason)
}

func (s *Server) dispatch(name string, arguments domain.Object) (domain.Object, error) {
	params, known := parameters[name]
	if !known {
		return nil, s.unfit(name, arguments, "unknown tool")
	}
	got, bad := convert(params, arguments)
	if len(bad) > 0 {
		// Field names only: the values are the caller's data.
		return nil, s.unfit(name, arguments, "arguments do not fit the tool: "+strings.Join(bad, ", "))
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
	if changeID == nil || token == nil {
		return nil, refuse(domain.Object{{Key: "mode", Value: "commit"}, {Key: "change_id", Value: changeID}},
			"a commit needs change_id and approval_token")
	}
	return s.Service.CommitChange(*changeID, *token)
}

var (
	errParse  = &jsonrpc.Error{Code: jsonrpc.CodeParseError, Message: "Parse error"}
	errParams = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "Invalid request parameters"}
)

// arguments reads a call's arguments. Absent or null means none.
func arguments(raw json.RawMessage) (domain.Object, error) {
	if len(raw) == 0 {
		return domain.Object{}, nil
	}
	// Go's decoder would quietly replace half a surrogate pair; the Python server cannot
	// read such a message at all.
	if domain.LoneSurrogate(raw) {
		return nil, errParse
	}
	value, err := domain.Decode(raw)
	if err != nil {
		return nil, errParse
	}
	switch v := value.(type) {
	case nil:
		return domain.Object{}, nil
	case domain.Object:
		return v, nil
	}
	return nil, errParams
}

// MCP makes the protocol server.
func (s *Server) MCP() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "ticket-mcp", Version: Version}, &mcp.ServerOptions{
		Instructions: Instructions,
		Capabilities: &mcp.ServerCapabilities{
			Prompts:   &mcp.PromptCapabilities{},
			Resources: &mcp.ResourceCapabilities{},
			Tools:     &mcp.ToolCapabilities{},
		},
		SetCacheable: func(_ context.Context, req mcp.Request, c *mcp.Cacheable) {
			if _, list := req.(*mcp.ListToolsRequest); list {
				c.TTLMs, c.CacheScope = toolListTTL, "private"
			}
		},
	})
	for _, tool := range definitions() {
		// Every call is answered by the middleware below, so this is never reached.
		server.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return nil, errors.New("not reached")
		})
	}
	server.AddReceivingMiddleware(s.middleware)
	return server
}

// middleware answers tool calls itself, so that every one, an unknown tool and arguments
// that fit no schema included, is refused and audited by the service. It also lists only
// the tools the user may call; hiding a tool is not the control.
func (s *Server) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "tools/call":
			params, ok := req.GetParams().(*mcp.CallToolParamsRaw)
			if !ok || params == nil {
				return nil, errParams
			}
			given, err := arguments(params.Arguments)
			if err != nil {
				return nil, err
			}
			text, isError := s.call(params.Name, given)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: isError}, nil
		case "tools/list":
			result, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			list, ok := result.(*mcp.ListToolsResult)
			if !ok {
				return nil, errors.New("unexpected tool list")
			}
			var failed error
			list.Tools = slices.DeleteFunc(slices.Clone(list.Tools), func(tool *mcp.Tool) bool {
				may, err := s.Service.MayUse(tool.Name)
				failed = errors.Join(failed, err)
				return !may
			})
			return list, failed
		case "logging/setLevel":
			// The SDK answers this even with no logging capability; the Python server does not.
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "Method not found"}
		}
		return next(ctx, method, req)
	}
}
