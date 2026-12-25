package mcpserver

// Which methods exist in which version of the protocol, and what each one's parameters
// must look like. A member that is not listed is ignored.

import (
	"encoding/json"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

type method struct {
	served       bool   // this server offers it; the others exist and are refused
	since, until string // the versions that have it; no until means it still exists
	bare         bool   // params may be left out before 2026
	params       shape
}

var methods = map[string]method{
	"initialize": {served: true, until: latestHandshake, params: shape{
		"protocolVersion": must(isText), "capabilities": must(isClientCapabilities), "clientInfo": must(isImplementation)}},
	"ping":                     {served: true, until: latestHandshake, bare: true},
	"tools/list":               {served: true, bare: true, params: page},
	"resources/list":           {served: true, bare: true, params: page},
	"resources/templates/list": {served: true, bare: true, params: page},
	"prompts/list":             {served: true, bare: true, params: page},
	"tools/call": {served: true, params: shape{
		"name": must(isText), "arguments": may(isObject), "task": may(isTask)}},
	"resources/read": {served: true, params: shape{
		"uri": must(isText)}},
	"prompts/get": {served: true, params: shape{
		"name": must(isText), "arguments": may(mapOf(isText))}},
	"server/discover":       {served: true, since: modernVersion},
	"subscriptions/listen":  {served: true, since: modernVersion, params: shape{"notifications": must(isFilter)}},
	"completion/complete":   {params: shape{"ref": must(isReference), "argument": must(isArgument), "context": may(isContext)}},
	"logging/setLevel":      {until: latestHandshake, params: shape{"level": must(isLevel)}},
	"resources/subscribe":   {until: latestHandshake, params: shape{"uri": must(isText)}},
	"resources/unsubscribe": {until: latestHandshake, params: shape{"uri": must(isText)}},
}

func (m method) fits(params any, modern bool) bool {
	if params == nil {
		return m.bare && !modern
	}
	object, ok := params.(domain.Object)
	if !ok || !m.params.is(object) {
		return false
	}
	meta, given := object.Get("_meta")
	if modern {
		return envelopeShape.is(meta)
	}
	return !given || meta == nil || metaShape.is(meta)
}

// A shape is what the members of an object must be.
type shape map[string]member

type member struct {
	required bool // otherwise it may be null or left out
	is       func(any) bool
}

func must(is func(any) bool) member { return member{true, is} }
func may(is func(any) bool) member  { return member{false, is} }

func (s shape) is(value any) bool {
	object, ok := value.(domain.Object)
	if !ok {
		return false
	}
	for name, m := range s {
		got, given := object.Get(name)
		if !m.required && got == nil {
			continue
		}
		if !given || !m.is(got) {
			return false
		}
	}
	return true
}

var (
	page      = shape{"cursor": may(isText)}
	metaShape = shape{"progressToken": may(isToken)}

	envelopeShape = shape{
		metaVersion: must(isText), metaCapabilities: must(isClientCapabilities),
		metaClient: may(isImplementation), metaLogLevel: may(isLevel), "progressToken": may(isToken),
	}
)

func isText(value any) bool {
	_, ok := value.(string)
	return ok
}

func isObject(value any) bool {
	_, ok := value.(domain.Object)
	return ok
}

func isWhole(value any) bool {
	_, problem := whole(value)
	return problem == ""
}

func isToken(value any) bool { return isText(value) || isWhole(value) }

// truthy reports a value that Python's library reads as true.
func truthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case json.Number:
		n, problem := whole(v)
		return problem == "" && n == "1"
	case string:
		switch domain.Lower(v) {
		case "1", "on", "t", "true", "y", "yes":
			return true
		}
	}
	return false
}

func isFlag(value any) bool {
	switch v := value.(type) {
	case bool:
		return true
	case json.Number:
		n, problem := whole(v)
		return problem == "" && (n == "0" || n == "1")
	case string:
		switch domain.Lower(v) {
		case "0", "off", "f", "false", "n", "no":
			return true
		}
		return truthy(v)
	}
	return false
}

func mapOf(is func(any) bool) func(any) bool {
	return func(value any) bool {
		object, ok := value.(domain.Object)
		for _, field := range object {
			ok = ok && is(field.Value)
		}
		return ok
	}
}

func listOf(is func(any) bool) func(any) bool {
	return func(value any) bool {
		list, ok := value.([]any)
		for _, item := range list {
			ok = ok && is(item)
		}
		return ok
	}
}

func oneOf(words ...string) func(any) bool {
	return func(value any) bool {
		for _, word := range words {
			if value == word {
				return true
			}
		}
		return false
	}
}

var isLevel = oneOf("alert", "critical", "debug", "emergency", "error", "info", "notice", "warning")

func isTask(value any) bool { return shape{"ttl": may(isWhole)}.is(value) }

func isArgument(value any) bool { return shape{"name": must(isText), "value": must(isText)}.is(value) }

func isContext(value any) bool { return shape{"arguments": may(mapOf(isText))}.is(value) }

func isReference(value any) bool {
	return shape{"type": must(oneOf("ref/prompt")), "name": must(isText), "title": may(isText)}.is(value) ||
		shape{"type": must(oneOf("ref/resource")), "uri": must(isText)}.is(value)
}

func isFilter(value any) bool {
	return shape{"toolsListChanged": may(isFlag), "promptsListChanged": may(isFlag),
		"resourcesListChanged": may(isFlag), "resourceSubscriptions": may(listOf(isText))}.is(value)
}

func isImplementation(value any) bool {
	icon := shape{"src": must(isText), "mimeType": may(isText), "sizes": may(listOf(isText)),
		"theme": may(oneOf("dark", "light"))}
	return shape{"name": must(isText), "version": must(isText), "title": may(isText),
		"description": may(isText), "websiteUrl": may(isText), "icons": may(listOf(icon.is))}.is(value)
}

func isClientCapabilities(value any) bool {
	return shape{"roots": may(isObject), "sampling": may(isObject), "elicitation": may(isObject),
		"tasks": may(isObject), "experimental": may(mapOf(isObject)), "extensions": may(mapOf(isObject))}.is(value)
}
