// Package fake is an in-memory ticketing system seeded from a fixture file. It lets the
// server, the tests and the demo run with no network and no account. It is a stand-in:
// passing against it says nothing about a real ticketing system.
package fake

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Backend holds synthetic tickets and articles in memory.
type Backend struct {
	mu       sync.Mutex
	order    []string
	tickets  map[string]domain.Ticket
	articles []domain.Article
	notes    map[string][]string
	// FailWith makes every call fail with this message, for tests.
	FailWith string
}

var _ ports.TicketBackend = (*Backend)(nil)

// New reads tickets and articles from a fixture.
func New(fixture []byte) (*Backend, error) {
	var raw struct {
		Tickets  []domain.Ticket  `json:"tickets"`
		Articles []domain.Article `json:"articles"`
	}
	if err := json.Unmarshal(fixture, &raw); err != nil {
		return nil, err
	}
	b := &Backend{tickets: map[string]domain.Ticket{}, articles: raw.Articles, notes: map[string][]string{}}
	for _, ticket := range raw.Tickets {
		if _, seen := b.tickets[ticket.Number]; !seen {
			b.order = append(b.order, ticket.Number)
		}
		b.tickets[ticket.Number] = ticket
	}
	return b, nil
}

func (b *Backend) check() error {
	if b.FailWith != "" {
		return ports.BackendError(b.FailWith)
	}
	return nil
}

// TicketNumber is a ticket number as ServiceNow writes it.
func (b *Backend) TicketNumber(text string) (string, error) { return domain.TicketNumber(text) }

// CheckNote accepts any note.
func (b *Backend) CheckNote(string) error { return nil }

// CheckChange accepts any change.
func (b *Backend) CheckChange(context.Context, domain.Ticket, domain.Change) error { return nil }

// SearchTickets matches on the short description, within groups.
func (b *Backend) SearchTickets(_ context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.check(); err != nil {
		return nil, err
	}
	needle := domain.Lower(text)
	var hits []domain.Ticket
	// Insertion order, which never changes: an offset always means the same place.
	for _, number := range b.order {
		t := b.tickets[number]
		if strings.Contains(domain.Lower(t.ShortDescription), needle) && slices.Contains(groups, t.AssignmentGroup) {
			hits = append(hits, t)
		}
	}
	if offset >= len(hits) {
		return nil, nil
	}
	return hits[offset:min(len(hits), offset+limit)], nil
}

// GetTicket returns the ticket with this number, or nil.
func (b *Backend) GetTicket(_ context.Context, number string) (*domain.Ticket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.check(); err != nil {
		return nil, err
	}
	ticket, found := b.tickets[number]
	if !found {
		return nil, nil
	}
	return &ticket, nil
}

// SearchKnowledge matches articles by title.
func (b *Backend) SearchKnowledge(_ context.Context, text string, limit int) ([]domain.Article, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.check(); err != nil {
		return nil, err
	}
	needle := domain.Lower(text)
	var found []domain.Article
	for _, a := range b.articles {
		if len(found) < limit && strings.Contains(domain.Lower(a.Title), needle) {
			found = append(found, a)
		}
	}
	return found, nil
}

// UpdateTicket adds the note, sets the state and moves the version on.
func (b *Backend) UpdateTicket(_ context.Context, ticket domain.Ticket, change domain.Change) (domain.Ticket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.check(); err != nil {
		return domain.Ticket{}, err
	}
	current, found := b.tickets[ticket.Number]
	if !found {
		return domain.Ticket{}, ports.BackendError("no such ticket")
	}
	if change.WorkNote != nil {
		b.notes[ticket.Number] = append(b.notes[ticket.Number], *change.WorkNote)
	}
	if change.State != nil {
		current.State = *change.State
	}
	if err := bump(&current); err != nil {
		return domain.Ticket{}, err
	}
	b.tickets[ticket.Number] = current
	return current, nil
}

func bump(ticket *domain.Ticket) error {
	version, err := strconv.Atoi(ticket.Version)
	if err != nil {
		return ports.BackendError("the sample ticket's version is not a number")
	}
	ticket.Version = strconv.Itoa(version + 1)
	return nil
}

// ReadBack reads the ticket again and looks for marker in its notes.
func (b *Backend) ReadBack(_ context.Context, ticket domain.Ticket, marker string) (*domain.AfterWrite, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.check(); err != nil {
		return nil, err
	}
	current, found := b.tickets[ticket.Number]
	if !found {
		return nil, nil
	}
	noted := slices.ContainsFunc(b.notes[ticket.Number], func(note string) bool { return strings.Contains(note, marker) })
	return &domain.AfterWrite{Ticket: current, NoteFound: noted}, nil
}

// Notes are the work notes written to a ticket, for tests.
func (b *Backend) Notes(number string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.notes[number])
}

// Touch moves a ticket's version on, as if someone else had edited it.
func (b *Backend) Touch(number string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ticket := b.tickets[number]
	if bump(&ticket) == nil {
		b.tickets[number] = ticket
	}
}
