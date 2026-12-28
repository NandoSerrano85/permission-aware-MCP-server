package httpcall

// An answer's JSON, read as the Python server's adapters read it. They write a field of
// almost any kind as text, and take a missing, null or empty one for no value; anything
// else out of shape is "an unexpected response". The one thing not followed: a list or an
// object where text is expected is unexpected here, and written out as Python prints it
// there.

import (
	"encoding/json"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// Item is value[name]: value must be an object that has it.
func Item(value any, name string) (any, error) {
	object, isObject := value.(domain.Object)
	if !isObject {
		return nil, Unexpected
	}
	found, has := object.Get(name)
	if !has {
		return nil, Unexpected
	}
	return found, nil
}

// Get is value.get(name): value must be an object, and what it lacks is nil.
func Get(value any, name string) (any, error) {
	object, isObject := value.(domain.Object)
	if !isObject {
		return nil, Unexpected
	}
	found, _ := object.Get(name)
	return found, nil
}

// List is a value that must be a list.
func List(value any) ([]any, error) {
	list, isList := value.([]any)
	if !isList {
		return nil, Unexpected
	}
	return list, nil
}

// Truthy is what Python takes for true: not null, false, zero, "" or an empty list or
// object.
func Truthy(value any) bool {
	switch value := value.(type) {
	case nil:
		return false
	case string:
		return value != ""
	case bool:
		return value
	case json.Number:
		number, err := value.Float64()
		return err != nil || number != 0
	case []any:
		return len(value) > 0
	case domain.Object:
		return len(value) > 0
	}
	return true // NaN, which is not zero
}

// Str is Python's str() of a value that is neither a list nor an object.
func Str(value any) (string, error) {
	switch value := value.(type) {
	case nil:
		return "None", nil
	case string:
		return value, nil
	case bool:
		if value {
			return "True", nil
		}
		return "False", nil
	case json.Number:
		return domain.NumberText(value), nil
	case float64: // only NaN is decoded to one
		return "nan", nil
	}
	return "", Unexpected
}

// Text is str(value or ""): no value reads as "".
func Text(value any) (string, error) {
	if !Truthy(value) {
		return "", nil
	}
	return Str(value)
}

// TextOf is str(value.get(name) or "").
func TextOf(value any, name string) (string, error) {
	found, err := Get(value, name)
	if err != nil {
		return "", err
	}
	return Text(found)
}

// StrOf is str(value[name]).
func StrOf(value any, name string) (string, error) {
	found, err := Item(value, name)
	if err != nil {
		return "", err
	}
	return Str(found)
}

// Reader reads values out of one answer, and keeps the first thing that was out of shape:
// after it, every read gives nothing, and Err says so.
type Reader struct{ err error }

// Err is Unexpected if anything read was out of shape.
func (r *Reader) Err() error { return r.err }

func kept[T any](r *Reader, value T, err error) T {
	if r.err != nil || err != nil {
		if r.err == nil {
			r.err = err
		}
		var none T
		return none
	}
	return value
}

// Fail records that something read was out of shape.
func (r *Reader) Fail() {
	if r.err == nil {
		r.err = Unexpected
	}
}

// Item is value[name].
func (r *Reader) Item(value any, name string) any {
	found, err := Item(value, name)
	return kept(r, found, err)
}

// Get is value.get(name).
func (r *Reader) Get(value any, name string) any {
	found, err := Get(value, name)
	return kept(r, found, err)
}

// List is a value that must be a list.
func (r *Reader) List(value any) []any {
	list, err := List(value)
	return kept(r, list, err)
}

// Str is str(value).
func (r *Reader) Str(value any) string {
	text, err := Str(value)
	return kept(r, text, err)
}

// Text is str(value or "").
func (r *Reader) Text(value any) string {
	text, err := Text(value)
	return kept(r, text, err)
}

// StrOf is str(value[name]).
func (r *Reader) StrOf(value any, name string) string { return r.Str(r.Item(value, name)) }

// TextOf is str(value.get(name) or "").
func (r *Reader) TextOf(value any, name string) string { return r.Text(r.Get(value, name)) }
