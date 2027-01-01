package mcpserver

// What a span says of a request. The words in it are this server's own, or are of a form
// that holds no text: a caller writes the method, the tool, the id and the trace context,
// and could write anything there.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// unknown stands in a span for a method or a tool that this server does not know.
const unknown = "unknown"

// The notifications that a client may send.
var notifications = map[string]bool{
	"notifications/initialized": true, "notifications/cancelled": true, "notifications/progress": true,
	"notifications/roots/list_changed": true, "notifications/tasks/status": true,
}

// An id is recorded when it is a number of a usual length or a UUID, which is what clients
// send. Any other could be a sentence.
var plainID = regexp.MustCompile(`^(-?[0-9]{1,20}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// markRefused marks a request's span failed, with the code of the error it is answered with.
func markRefused(span telemetry.Span, refused domain.Object) {
	code, _ := refused.Get("code")
	text := fmt.Sprint(code)
	span.Set(telemetry.Text("rpc.response.status_code", text))
	span.Fail(text)
}

// trace begins the span of a message: under the span its _meta names, or else under the one
// the conversation is in.
func (c *conversation) trace(m *message, params domain.Object) (context.Context, telemetry.Span) {
	method := m.method
	if _, known := methods[method]; !known && !notifications[method] {
		method = unknown
	}
	name := method
	about := []telemetry.Attribute{
		telemetry.Text("mcp.method.name", method), telemetry.Text("mcp.protocol.version", c.version),
	}
	id, _ := m.id.(string)
	if number, isNumber := m.id.(json.Number); isNumber {
		id = string(number)
	}
	if plainID.MatchString(id) {
		about = append(about, telemetry.Text("jsonrpc.request.id", id))
	}
	if method == "tools/call" {
		given, _ := params.Get("name")
		tool, _ := given.(string)
		if _, known := c.server.parameters(tool); !known {
			tool = unknown
		}
		name += " " + tool
		about = append(about, telemetry.Text("gen_ai.operation.name", "execute_tool"),
			telemetry.Text("gen_ai.tool.name", tool))
	}
	given, _ := params.Get("_meta")
	meta, _ := given.(domain.Object)
	parent, _ := meta.Get("traceparent")
	parentText, _ := parent.(string)
	return telemetry.Start(telemetry.From(c.ctx, parentText), name, telemetry.Server, about...)
}
