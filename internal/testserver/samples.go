//go:build testserver

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
)

// recorder is the sample ticketing system, as slow as it was told to be, writing down each
// request before it is answered. evals/process.py says what the variables mean and what a
// line holds.
type recorder struct {
	*fake.Backend
	delay time.Duration
	log   *os.File
}

func sampleSystem() (ports.TicketBackend, error) {
	tickets, made := samples.Tickets, &recorder{}
	var err error
	if path := os.Getenv("TICKET_MCP_TEST_TICKETS_FILE"); path != "" {
		if tickets, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	if made.Backend, err = fake.New(tickets); err != nil {
		return nil, err
	}
	if text := os.Getenv("TICKET_MCP_TEST_BACKEND_DELAY_MS"); text != "" {
		ms, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, err
		}
		made.delay = time.Duration(ms * float64(time.Millisecond))
	}
	if path := os.Getenv("TICKET_MCP_TEST_BACKEND_LOG"); path != "" {
		// Several servers append to it, each line in one write.
		if made.log, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
			return nil, err
		}
	}
	return made, nil
}

type request struct {
	Call     string  `json:"call"`
	WaitedMS float64 `json:"waited_ms"`
}

type update struct {
	request
	Number   string  `json:"number"`
	WorkNote *string `json:"work_note"`
	State    *string `json:"state"`
}

func (r *recorder) wait(call string) request {
	began := time.Now()
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	return request{call, float64(time.Since(began)) / float64(time.Millisecond)}
}

func (r *recorder) write(made any) {
	if r.log == nil {
		return
	}
	line, err := json.Marshal(made)
	if err == nil {
		_, err = r.log.Write(append(line, '\n'))
	}
	if err != nil { // a run that cannot be graded must not look like one that did nothing
		panic(fmt.Sprintf("cannot write down a request: %v", err))
	}
}

func (r *recorder) SearchTickets(ctx context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error) {
	r.write(r.wait("search_tickets"))
	return r.Backend.SearchTickets(ctx, text, limit, groups, offset)
}

func (r *recorder) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	r.write(r.wait("get_ticket"))
	return r.Backend.GetTicket(ctx, number)
}

func (r *recorder) SearchKnowledge(ctx context.Context, text string, limit int) ([]domain.Article, error) {
	r.write(r.wait("search_knowledge"))
	return r.Backend.SearchKnowledge(ctx, text, limit)
}

func (r *recorder) UpdateTicket(ctx context.Context, ticket domain.Ticket, change domain.Change) (domain.Ticket, error) {
	r.write(update{r.wait("update_ticket"), ticket.Number, change.WorkNote, change.State})
	return r.Backend.UpdateTicket(ctx, ticket, change)
}

func (r *recorder) ReadBack(ctx context.Context, ticket domain.Ticket, marker string) (*domain.AfterWrite, error) {
	r.write(r.wait("read_back"))
	return r.Backend.ReadBack(ctx, ticket, marker)
}
