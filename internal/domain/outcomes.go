package domain

// What a commit did, checked by reading the ticket again, and kept for a repeat. A
// ticketing system can answer a write with success and not show it, or with an error
// after the write landed, so neither answer is trusted on its own.

import (
	"errors"
	"fmt"
	"strings"
)

// Discrepancy says how the re-read ticket differs from the change, or "" if it shows all
// of it. Every write adds a note with the change's id, so the note is looked for even
// when the change only sets a state.
func Discrepancy(change Change, after *AfterWrite) string {
	if after == nil {
		return "the ticket can no longer be found"
	}
	var differences []string
	if after.Exposed {
		differences = append(differences, "THE WORK NOTE WAS POSTED WHERE THE CUSTOMER CAN READ IT")
	} else if !after.NoteFound {
		differences = append(differences, "its work notes do not include this change")
	}
	if change.State != nil && Fold(after.Ticket.State) != Fold(*change.State) {
		differences = append(differences, fmt.Sprintf("its state is '%s', not '%s'",
			Visible(after.Ticket.State), Visible(*change.State)))
	}
	return strings.Join(differences, "; ")
}

// Landed reports whether the re-read shows any trace of the change: its work note.
func Landed(after *AfterWrite) bool { return after != nil && (after.NoteFound || after.Exposed) }

// Rejected is what a commit is told of a change an operator rejected on their own device.
const Rejected = "an operator rejected this change on their device. Nothing was written. Do not propose " +
	"it again unless the user asks"

var kept = Format{ASCII: true, SortKeys: true}

// KeptResult is a commit's result, as kept for a repeat.
func KeptResult(result Object) string { return kept.Encode(Object{{"result", result}}) }

// KeptRefusal is a commit's refusal, as kept for a repeat.
func KeptRefusal(message string) string { return kept.Encode(Object{{"refusal", message}}) }

// WasRejected reports whether a change's kept outcome is an operator's rejection.
func WasRejected(outcome *string) bool { return outcome != nil && *outcome == KeptRefusal(Rejected) }

// ReadKept returns the result, or the refusal's message, from a kept outcome.
func ReadKept(text string) (result Object, refusal string, err error) {
	value, err := Decode([]byte(text))
	if err != nil {
		return nil, "", err
	}
	object, ok := value.(Object)
	if !ok {
		return nil, "", errors.New("a kept outcome is not an object")
	}
	if found, ok := object.Get("result"); ok {
		if result, ok := found.(Object); ok {
			return result, "", nil
		}
		return nil, "", errors.New("a kept result is not an object")
	}
	if found, ok := object.Get("refusal"); ok {
		if refusal, ok := found.(string); ok {
			return nil, refusal, nil
		}
	}
	return nil, "", errors.New("a kept outcome holds neither a result nor a refusal")
}
