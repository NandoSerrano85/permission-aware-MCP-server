package adapters_test

// Every state store keeps the same promises: SQLite, and PostgreSQL when a test database is
// given in TICKET_MCP_TEST_POSTGRES_URL. These are the cases of tests/test_state_contract.py.
// Each PostgreSQL test runs in a schema of its own, created and dropped around it.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// pgURL is read by the tests and not before them, or Go's test cache would not notice that it
// was set, and would show an old "ok" with these tests skipped.
func pgURL() string { return os.Getenv("TICKET_MCP_TEST_POSTGRES_URL") }

const child = "TICKET_MCP_TEST_STATE_CHILD" // "job|kind|where|n"

type store interface {
	ports.StateStore
	Close() error
}

// open opens a store from a description that another process can be given too.
func open(kind, where string) (store, error) {
	if kind == "sqlite" {
		return sqlite.Open(where)
	}
	return postgres.Open(pgURL(), where, postgres.Wait)
}

// TestMain lets the tests run this binary as another process working on the same store.
func TestMain(m *testing.M) {
	job := os.Getenv(child)
	if job == "" {
		os.Exit(m.Run())
	}
	if err := work(strings.Split(job, "|")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func work(job []string) error {
	state, err := open(job[1], job[2])
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	switch job[0] {
	case "append":
		for i := range 25 {
			if _, err := state.AppendAudit(float64(i), "p"+job[3], "bob", "search_tickets", "h", "allowed", strconv.Itoa(i)); err != nil {
				return err
			}
		}
	case "count":
		for range 25 {
			if _, err := state.CountCalls([]ports.RateKey{{Key: "user:alice", Limit: 10_000}}, 600, 0); err != nil {
				return err
			}
		}
	case "approve":
		_, _, err = state.AddApproval("chg_1", printed, "op"+job[3], 1_001)
	}
	return err
}

// processes runs one job in several processes at once.
func processes(t *testing.T, count int, job, kind, where string) {
	t.Helper()
	var wait sync.WaitGroup
	for n := range count {
		wait.Go(func() {
			command := exec.Command(os.Args[0])
			command.Env = append(os.Environ(), fmt.Sprintf("%s=%s|%s|%s|%d", child, job, kind, where, n))
			if out, err := command.CombinedOutput(); err != nil {
				t.Errorf("process %d: %v: %s", n, err, out)
			}
		})
	}
	wait.Wait()
}

func hexName(prefix string) string {
	raw := make([]byte, 6)
	_, _ = rand.Read(raw)
	return prefix + hex.EncodeToString(raw)
}

// owner runs statements as the test database's owner, a superuser.
func owner(t *testing.T, statements ...string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), pgURL())
	must(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	for _, statement := range statements {
		if _, err := conn.Exec(context.Background(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func needsPostgres(t *testing.T) {
	t.Helper()
	if pgURL() == "" {
		t.Skip("TICKET_MCP_TEST_POSTGRES_URL is not set")
	}
}

// newSchema is a migrated schema of the test's own.
func newSchema(t *testing.T) string {
	t.Helper()
	needsPostgres(t)
	schema := hexName("t_")
	_, err := postgres.Migrate(pgURL(), schema, "")
	must(t, err)
	t.Cleanup(func() { owner(t, "DROP SCHEMA "+schema+" CASCADE") })
	return schema
}

func opened(t *testing.T, kind, where string) store {
	t.Helper()
	state, err := open(kind, where)
	must(t, err)
	t.Cleanup(func() { _ = state.Close() })
	return state
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func same(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

// yes and no check a store's answer, of any of its methods that say whether they did it.
func yes(t *testing.T) func(bool, error) {
	return func(did bool, err error) { t.Helper(); must(t, err); same(t, did, true) }
}

func no(t *testing.T) func(bool, error) {
	return func(did bool, err error) { t.Helper(); must(t, err); same(t, did, false) }
}

func text(s string) *string { return &s }

func number(f float64) *float64 { return &f }

// printed is the fingerprint every change of these tests is stored with.
var printed = strings.Repeat("f", 64)

func pending(id string, expiresAt float64) domain.PendingChange {
	return domain.PendingChange{
		ChangeID: id, User: "alice", TicketNumber: "INC0010001", TicketSysID: "sys1", TicketVersion: "3",
		Change: domain.Change{WorkNote: text("checked the logs")}, Fingerprint: printed,
		CreatedAt: 1_000, ExpiresAt: expiresAt, Risk: domain.Normal, ApprovalsNeeded: 1,
	}
}

func intact(t *testing.T, state store) []domain.AuditEntry {
	t.Helper()
	entries, head, err := state.AuditSnapshot()
	must(t, err)
	if head == nil {
		t.Fatal("no head")
	}
	if seq, broken := domain.FirstProblem(entries, head); broken {
		t.Fatal("the chain is broken at", seq)
	}
	return entries
}

func found(t *testing.T, state store, id string) *domain.PendingChange {
	t.Helper()
	p, err := state.Pending(id)
	must(t, err)
	return p
}

type place struct{ kind, where string }

// switched makes the audit entry of a switch to value.
func switched(at float64, user, value string) func(string) domain.AuditEntry {
	return func(before string) domain.AuditEntry {
		return domain.AuditEntry{At: at, Session: "operator", User: user, Tool: "auto-approve", ArgsHash: "h",
			Outcome: "changed", Detail: before + " -> " + value}
	}
}

// loseHead takes the head of the audit log away, so that nothing can be logged.
func loseHead(t *testing.T, at place) {
	t.Helper()
	if at.kind != "sqlite" {
		owner(t, "ALTER TABLE "+at.where+".audit_head DISABLE TRIGGER USER", "DELETE FROM "+at.where+".audit_head")
		return
	}
	db, err := sql.Open("sqlite", at.where)
	must(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec("DELETE FROM audit_head")
	must(t, err)
}

var contract = []struct {
	name string
	test func(*testing.T, store, place)
}{
	{"mode defaults to normal and is a setting", func(t *testing.T, s store, _ place) {
		for _, step := range [][2]string{{"", "normal"}, {"paused", ""}, {"read-only", "paused"}, {"", "read-only"}} {
			var got string
			var err error
			if step[0] == "" {
				got, err = s.Mode()
			} else {
				got, err = s.SetSetting("mode", step[0])
			}
			must(t, err)
			same(t, got, step[1])
		}
	}},
	{"a pending change comes back as it went in", func(t *testing.T, s store, _ place) {
		want := pending("chg_1", 2_000.123456)
		want.Change = domain.Change{WorkNote: text("two\nlines — café, 日本, 🙂 'quoted' \\n $1"), State: text("On Hold")}
		must(t, s.AddPending(want))
		same(t, found(t, s, "chg_1"), &want)
		must(t, s.AddPending(pending("chg_2", 2_000)))
		plain := pending("chg_2", 2_000)
		same(t, found(t, s, "chg_2"), &plain)
		same(t, found(t, s, "chg_nope"), (*domain.PendingChange)(nil))
	}},
	{"expired pending changes and cursors are purged", func(t *testing.T, s store, _ place) {
		must(t, s.AddPending(pending("old", 100)))
		must(t, s.AddPending(pending("new", 900)))
		must(t, s.PurgePending(500))
		same(t, found(t, s, "old") == nil, true)
		same(t, found(t, s, "new") != nil, true)
		old := domain.SearchCursor{Key: "k-old", User: "alice", Binding: "b", Position: 20, CreatedAt: 1, ExpiresAt: 100}
		fresh := domain.SearchCursor{Key: "k-new", User: "alice", Binding: "b", Position: 40, CreatedAt: 1, ExpiresAt: 900}
		must(t, s.AddCursor(old))
		must(t, s.AddCursor(fresh))
		must(t, s.PurgeCursors(500))
		got, err := s.Cursor("k-old")
		must(t, err)
		same(t, got, (*domain.SearchCursor)(nil))
		got, err = s.Cursor("k-new")
		must(t, err)
		same(t, got, &fresh)
	}},
	{"a change is approved once", func(t *testing.T, s store, _ place) {
		hash := strings.Repeat("h", 64)
		must(t, s.AddPending(pending("chg_1", 2_000)))
		yes(t)(s.Approve("chg_1", printed, hash, 1_300, "operator"))
		no(t)(s.Approve("chg_1", printed, strings.Repeat("x", 64), 1_300, "someone else"))
		no(t)(s.Approve("chg_nope", printed, hash, 1_300, "operator"))
		want := pending("chg_1", 2_000)
		want.TokenHash, want.TokenExpiresAt, want.ApprovedBy = &hash, number(1_300), text("operator")
		same(t, found(t, s, "chg_1"), &want)
	}},
	{"an approval is given back only as itself, and only before the change is used", func(t *testing.T, s store, _ place) {
		first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
		must(t, s.AddPending(pending("chg_1", 2_000)))
		no(t)(s.GiveBack("chg_1", first))
		yes(t)(s.Approve("chg_1", printed, first, 1_300, "operator"))
		no(t)(s.GiveBack("chg_1", second))
		yes(t)(s.GiveBack("chg_1", first))
		want := pending("chg_1", 2_000)
		same(t, found(t, s, "chg_1"), &want)
		yes(t)(s.Approve("chg_1", printed, second, 1_300, "operator"))
		no(t)(s.GiveBack("chg_1", first))
		yes(t)(s.MarkUsed("chg_1", 1_100))
		no(t)(s.GiveBack("chg_1", second))
	}},
	{"a commit outcome is kept once and only after a claim", func(t *testing.T, s store, _ place) {
		must(t, s.AddPending(pending("chg_1", 2_000)))
		no(t)(s.RecordOutcome("chg_1", `{"result":{}}`))
		yes(t)(s.MarkUsed("chg_1", 1_100))
		yes(t)(s.RecordOutcome("chg_1", `{"result":{"written":true}}`))
		no(t)(s.RecordOutcome("chg_1", `{"refusal":"later"}`))
		no(t)(s.RecordOutcome("chg_nope", `{"result":{}}`))
		stored := found(t, s, "chg_1")
		same(t, stored.Outcome, text(`{"result":{"written":true}}`))
		same(t, stored.UsedAt, number(1_100))
	}},
	{"a change is closed with its outcome in one step, and only if nothing claimed it", func(t *testing.T, s store, _ place) {
		must(t, s.AddPending(pending("chg_1", 2_000)))
		must(t, s.AddPending(pending("chg_2", 2_000)))
		yes(t)(s.Approve("chg_1", printed, strings.Repeat("h", 64), 1_300, "operator")) // which does not prevent it
		yes(t)(s.CloseWith("chg_1", `{"refusal":"no"}`, 1_100.25))
		no(t)(s.CloseWith("chg_1", `{"refusal":"again"}`, 1_200))
		no(t)(s.MarkUsed("chg_1", 1_200))
		no(t)(s.RecordOutcome("chg_1", `{"result":{}}`))
		stored := found(t, s, "chg_1")
		same(t, stored.Outcome, text(`{"refusal":"no"}`))
		same(t, stored.UsedAt, number(1_100.25))
		yes(t)(s.MarkUsed("chg_2", 1_100))
		no(t)(s.CloseWith("chg_2", `{"refusal":"no"}`, 1_100))
		same(t, found(t, s, "chg_2").Outcome, (*string)(nil))
		no(t)(s.CloseWith("chg_nope", `{"refusal":"no"}`, 1_100))
	}},
	{"of many concurrent claims exactly one wins", func(t *testing.T, s store, _ place) {
		must(t, s.AddPending(pending("chg_1", 2_000)))
		won := make([]bool, 8)
		together(8, func(n int) {
			var err error
			if n%2 == 0 {
				won[n], err = s.MarkUsed("chg_1", 1_100)
			} else {
				won[n], err = s.CloseWith("chg_1", `{"refusal":"no"}`, 1_100)
			}
			if err != nil {
				t.Error(err)
			}
		})
		winners := 0
		for _, w := range won {
			if w {
				winners++
			}
		}
		same(t, winners, 1)
		no(t)(s.Approve("chg_1", printed, strings.Repeat("h", 64), 1, "late")) // a used change cannot be approved
	}},
	{"audit entries chain and filter by session", func(t *testing.T, s store, _ place) {
		for i := range 5 {
			entry, err := s.AppendAudit(float64(i)+0.123456, fmt.Sprintf("s%d", i%2), "alice", "get_ticket", "h", "allowed", fmt.Sprintf("d%d", i))
			must(t, err)
			same(t, entry.Seq, i+1)
		}
		entries, head, err := s.AuditSnapshot()
		must(t, err)
		same(t, len(entries), 5)
		same(t, head, &domain.AuditHead{Seq: 5, EntryHash: entries[4].EntryHash})
		intact(t, s)
		one, err := s.AuditEntries("s1")
		must(t, err)
		same(t, []string{one[0].Detail, one[1].Detail}, []string{"d1", "d3"})
		same(t, len(one), 2)
		all, err := s.AuditEntries("")
		must(t, err)
		same(t, all, entries)
	}},
	{"concurrent appends from one process keep one chain", func(t *testing.T, s store, _ place) {
		together(8, func(n int) {
			for i := range 25 {
				if _, err := s.AppendAudit(float64(i), fmt.Sprintf("t%d", n), "alice", "get_ticket", "h", "allowed", strconv.Itoa(i)); err != nil {
					t.Error(err)
				}
			}
		})
		same(t, len(intact(t, s)), 200)
	}},
	{"concurrent appends from processes keep one chain", func(t *testing.T, s store, at place) {
		processes(t, 4, "append", at.kind, at.where)
		same(t, len(intact(t, s)), 100)
	}},
	{"calls counted from many processes are counted exactly", func(t *testing.T, s store, at place) {
		processes(t, 4, "count", at.kind, at.where)
		counts(t, s, 600, 0, []int{101}, ports.RateKey{Key: "user:alice", Limit: 10_000})
	}},
	{"call counts are per key and per window and old windows go", func(t *testing.T, s store, _ place) {
		alice, bob := ports.RateKey{Key: "user:alice", Limit: 10_000}, ports.RateKey{Key: "user:bob", Limit: 10_000}
		counts(t, s, 0, 0, []int{1}, alice)
		counts(t, s, 0, 0, []int{2}, alice)
		counts(t, s, 0, 0, []int{1}, bob)
		counts(t, s, 60, 0, []int{1}, alice) // a new window starts at one
		// A new window forgets the windows before 60; counting in the first starts again.
		counts(t, s, 60, 60, []int{1}, bob)
		counts(t, s, 0, 0, []int{1}, alice)
	}},
	{"counting stops at the first key over its limit", func(t *testing.T, s store, _ place) {
		own, all := ports.RateKey{Key: "user:alice", Limit: 2}, ports.RateKey{Key: "all-users", Limit: 100}
		counts(t, s, 0, 0, []int{1, 1}, own, all)
		counts(t, s, 0, 0, []int{2, 2}, own, all)
		counts(t, s, 0, 0, []int{3}, own, all) // over its own limit: everyone's is spared
		counts(t, s, 0, 0, []int{3}, all)
	}},
	{"a hold keeps the later time", func(t *testing.T, s store, _ place) {
		held := func(key string, want float64, is bool) {
			t.Helper()
			until, found, err := s.HeldUntil(key)
			must(t, err)
			same(t, []any{until, found}, []any{want, is})
		}
		held("account:shared", 0, false)
		must(t, s.Hold("account:shared", 1_030))
		must(t, s.Hold("account:shared", 1_010))
		held("account:shared", 1_030, true)
		must(t, s.Hold("account:shared", 1_090))
		held("account:shared", 1_090, true)
		held("account:user:bob", 0, false)
	}},
	{"risk and approvals are kept and each operator counts once", func(t *testing.T, s store, _ place) {
		change := pending("chg_1", 2_000)
		change.Risk, change.ApprovalsNeeded = domain.High, 3
		must(t, s.AddPending(change))
		same(t, found(t, s, "chg_1"), &change)
		approvers(t, s, "chg_1")
		for _, step := range []struct {
			who  string
			new  bool
			want []string
		}{{"bob", true, []string{"bob"}}, {"bob", false, []string{"bob"}}, {"carol", true, []string{"bob", "carol"}}} {
			added, so, err := s.AddApproval("chg_1", printed, step.who, float64(1_001+len(step.want)))
			must(t, err)
			same(t, []any{added, so}, []any{step.new, step.want})
		}
		approvers(t, s, "chg_1", "bob", "carol")
	}},
	{"two operators approving at once are counted together", func(t *testing.T, s store, _ place) {
		for n := range 40 {
			id := fmt.Sprintf("chg_%d", n)
			must(t, s.AddPending(pending(id, 2_000)))
			seen := make([]int, 2)
			together(2, func(n int) {
				_, so, err := s.AddApproval(id, printed, []string{"bob", "carol"}[n], 1_001)
				if err != nil {
					t.Error(err)
				}
				seen[n] = len(so)
			})
			same(t, slices.Max(seen), 2) // someone must see that the change now has both approvals
		}
	}},
	{"one operator approving many times at once counts once", func(t *testing.T, s store, _ place) {
		for n := range 20 {
			id := fmt.Sprintf("chg_%d", n)
			change := pending(id, 2_000)
			change.Risk, change.ApprovalsNeeded = domain.High, 2
			must(t, s.AddPending(change))
			new := make([]bool, 6)
			together(6, func(n int) {
				added, so, err := s.AddApproval(id, printed, "bob", 1_001)
				if err != nil || len(so) != 1 {
					t.Error(so, err)
				}
				new[n] = added
			})
			same(t, len(slices.DeleteFunc(new, func(added bool) bool { return !added })), 1)
			approvers(t, s, id, "bob")
		}
	}},
	{"an approval lands only on the change that was fingerprinted", func(t *testing.T, s store, _ place) {
		other := strings.Repeat("e", 64)
		must(t, s.AddPending(pending("chg_1", 2_000)))
		for _, stale := range []string{other, "", strings.ToUpper(printed), printed + " ", "%"} {
			added, so, err := s.AddApproval("chg_1", stale, "bob", 1_001)
			must(t, err)
			same(t, []any{added, so}, []any{false, []string{}})
			no(t)(s.Approve("chg_1", stale, strings.Repeat("h", 64), 1_300, "bob"))
		}
		// Nor on a change that is not there, whatever its fingerprint is said to be.
		added, so, err := s.AddApproval("chg_nope", printed, "bob", 1_001)
		must(t, err)
		same(t, []any{added, so}, []any{false, []string{}})
		approvers(t, s, "chg_1")
		want := pending("chg_1", 2_000)
		same(t, found(t, s, "chg_1"), &want) // and it has no token
		added, so, err = s.AddApproval("chg_1", printed, "bob", 1_001)
		must(t, err)
		same(t, []any{added, so}, []any{true, []string{"bob"}})
		yes(t)(s.Approve("chg_1", printed, strings.Repeat("h", 64), 1_300, "bob"))
	}},
	{"operators approving at once from many processes are all recorded", func(t *testing.T, s store, at place) {
		must(t, s.AddPending(pending("chg_1", 2_000)))
		processes(t, 5, "approve", at.kind, at.where)
		approvers(t, s, "chg_1", "op0", "op1", "op2", "op3", "op4")
	}},
	{"approvals go with their expired change", func(t *testing.T, s store, _ place) {
		for id, expires := range map[string]float64{"chg_old": 1_500, "chg_new": 5_000} {
			must(t, s.AddPending(pending(id, expires)))
			_, _, err := s.AddApproval(id, printed, "bob", 1_001)
			must(t, err)
		}
		must(t, s.PurgePending(2_000))
		approvers(t, s, "chg_old")
		approvers(t, s, "chg_new", "bob")
	}},
	{"the queue holds changes neither committed nor expired oldest first", func(t *testing.T, s store, _ place) {
		for _, c := range []struct {
			id               string
			created, expires float64
		}{{"chg_new", 1_200, 5_000}, {"chg_old", 1_100, 5_000}, {"chg_gone", 1_000, 1_500}, {"chg_done", 1_000, 5_000}} {
			change := pending(c.id, c.expires)
			change.CreatedAt = c.created
			must(t, s.AddPending(change))
		}
		yes(t)(s.MarkUsed("chg_done", 1_300))
		open, err := s.OpenChanges(2_000)
		must(t, err)
		same(t, len(open), 2)
		same(t, []string{open[0].ChangeID, open[1].ChangeID}, []string{"chg_old", "chg_new"})
		open, err = s.OpenChanges(9_000)
		must(t, err)
		same(t, len(open), 0)
	}},
	{"audit counts come by bucket tool and outcome", func(t *testing.T, s store, _ place) {
		for _, e := range []struct {
			at            float64
			tool, outcome string
		}{
			{90, "get_ticket", "allowed"}, // before the range: not counted
			{100, "get_ticket", "allowed"}, {159, "get_ticket", "allowed"}, {130, "update_ticket", "denied"},
			{220, "get_ticket", "allowed"}, {399, "approve", "approved"},
		} {
			_, err := s.AppendAudit(e.at, "s", "alice", e.tool, "h", e.outcome, "d")
			must(t, err)
		}
		got, err := s.AuditCounts(100, 60)
		must(t, err)
		same(t, got, []ports.OutcomeCount{
			{Start: 100, Tool: "get_ticket", Outcome: "allowed", Calls: 2},
			{Start: 100, Tool: "update_ticket", Outcome: "denied", Calls: 1},
			{Start: 220, Tool: "get_ticket", Outcome: "allowed", Calls: 1},
			{Start: 340, Tool: "approve", Outcome: "approved", Calls: 1},
		})
		got, err = s.AuditCounts(1_000, 60)
		must(t, err)
		same(t, len(got), 0)
	}},
	{"call counts are read for one window", func(t *testing.T, s store, _ place) {
		all := ports.RateKey{Key: "all-users", Limit: 600}
		for n := range 3 {
			counts(t, s, 120, 0, []int{n + 1, n + 1}, ports.RateKey{Key: "user:alice", Limit: 60}, all)
		}
		counts(t, s, 120, 0, []int{1, 4}, ports.RateKey{Key: "user:bob", Limit: 60}, all)
		got, err := s.CallCounts(120)
		must(t, err)
		same(t, got, map[string]int{"user:alice": 3, "user:bob": 1, "all-users": 4})
		got, err = s.CallCounts(180)
		must(t, err)
		same(t, got, map[string]int{})
	}},
	{"a review keeps its first showing and its first decision", func(t *testing.T, s store, _ place) {
		must(t, s.NoteShown("chg_1", "carol", "approval page", "normal", 40, 100))
		must(t, s.NoteShown("chg_1", "carol", "terminal", "normal", 40, 150)) // shown again
		must(t, s.NoteDecided("chg_1", "carol", "approval page", "normal", 40, 104))
		must(t, s.NoteDecided("chg_1", "carol", "approval page", "normal", 40, 300)) // never moves
		reviews(t, s, 0, "", domain.Review{ChangeID: "chg_1", Operator: "carol", Channel: "approval page", Risk: "normal",
			Words: 40, SeenAt: 100, ShownAt: number(100), DecidedAt: number(104)})
	}},
	{"an approval never shown is kept untimed", func(t *testing.T, s store, _ place) {
		must(t, s.NoteDecided("chg_2", "dana", "slack", "high", 30, 200))
		reviews(t, s, 0, "dana", domain.Review{ChangeID: "chg_2", Operator: "dana", Channel: "slack", Risk: "high",
			Words: 30, SeenAt: 200, DecidedAt: number(200)})
	}},
	{"reviews are read by time and operator and old ones go", func(t *testing.T, s store, _ place) {
		var all []domain.Review
		for i, who := range []string{"carol", "dana", "carol"} {
			at := float64(100 * (i + 1))
			must(t, s.NoteShown(fmt.Sprintf("chg_%d", i+1), who, "terminal", "low", 10, at))
			all = append(all, domain.Review{ChangeID: fmt.Sprintf("chg_%d", i+1), Operator: who, Channel: "terminal",
				Risk: "low", Words: 10, SeenAt: at, ShownAt: number(at)})
		}
		reviews(t, s, 150, "", all[1], all[2])
		reviews(t, s, 0, "carol", all[0], all[2])
		must(t, s.PurgeReviews(250))
		reviews(t, s, 0, "", all[2])
	}},
	{"settings return what they replace", func(t *testing.T, s store, _ place) {
		_, set, err := s.Setting("auto_approve")
		must(t, err)
		same(t, set, false)
		for _, step := range [][2]string{{"on", ""}, {"off", "on"}} {
			before, err := s.SetSetting("auto_approve", step[0])
			must(t, err)
			same(t, before, step[1])
		}
		value, set, err := s.Setting("auto_approve")
		must(t, err)
		same(t, []any{value, set}, []any{"off", true})
		mode, err := s.Mode()
		must(t, err)
		same(t, mode, "normal") // other settings are left alone
	}},
	{"a switch is logged with what it replaced", func(t *testing.T, s store, _ place) {
		for i, step := range [][2]string{{"on", ""}, {"off", "on"}, {"off", "off"}} {
			before, err := s.Switch("auto_approve", step[0], switched(float64(i), "dana", step[0]))
			must(t, err)
			same(t, before, step[1])
			value, _, err := s.Setting("auto_approve")
			must(t, err)
			same(t, value, step[0])
		}
		var got []string
		for _, e := range intact(t, s) {
			got = append(got, fmt.Sprintf("%v %s %s %s %s %s", e.At, e.Session, e.User, e.Tool, e.Outcome, e.Detail))
		}
		same(t, got, []string{"0 operator dana auto-approve changed  -> on", "1 operator dana auto-approve changed on -> off",
			"2 operator dana auto-approve changed off -> off"})
	}},
	{"of two switches at once, one finds what the other set", func(t *testing.T, s store, at place) {
		other := opened(t, at.kind, at.where)
		for i := range 20 {
			key := fmt.Sprintf("switch %d", i)
			var both sync.WaitGroup
			for who, state := range []store{s, other} {
				both.Go(func() {
					_, err := state.Switch(key, fmt.Sprint(who), switched(float64(i), "dana", fmt.Sprint(who)))
					if err != nil {
						t.Error(err)
					}
				})
			}
			both.Wait()
		}
		all := intact(t, s)
		same(t, len(all), 40)
		for i := 0; i < len(all); i += 2 {
			if first := strings.TrimPrefix(all[i].Detail, " -> "); !strings.HasPrefix(all[i+1].Detail, first+" -> ") {
				t.Errorf("%q, then %q", all[i].Detail, all[i+1].Detail)
			}
		}
	}},
	{"a switch that cannot be logged is not made", func(t *testing.T, s store, at place) {
		_, err := s.SetSetting("auto_approve", "off")
		must(t, err)
		loseHead(t, at)
		if _, err := s.Switch("auto_approve", "on", switched(1, "dana", "on")); err == nil || !strings.Contains(err.Error(), "head is missing") {
			t.Fatal(err)
		}
		value, _, err := s.Setting("auto_approve")
		must(t, err)
		same(t, value, "off")
		all, err := s.AuditEntries("")
		must(t, err)
		same(t, len(all), 0)
	}},
	{"a call refused for its shape is audited and counted", func(t *testing.T, s store, _ place) {
		alice := serviceOn(t, s, func(p *domain.ScopePolicy) { p.Limits.CallsPerMinute = 2 })
		must(t, alice.RejectMalformed(service.Unnamed, nil, "Parse error"))
		must(t, alice.RejectMalformed("x\x00\u202e", domain.Object{{Key: "number", Value: "\x00"}}, "Invalid request parameters"))
		must(t, alice.RejectMalformed("get_ticket", nil, "Parse error"))
		const said = "refused before reaching a tool: "
		var got [][3]string
		for _, e := range intact(t, s) {
			got = append(got, [3]string{e.Tool, e.Outcome, e.Detail})
		}
		same(t, got, [][3]string{
			{"(no name)", "denied", said + "Parse error"},
			{`x\x00\u202e`, "denied", said + "Invalid request parameters"},
			{"get_ticket", "denied", "rate limit exceeded"},
		})
	}},
	{"a whole approved change runs on the store", func(t *testing.T, s store, _ place) {
		alice := serviceOn(t, s, nil)
		preview, err := alice.PreviewChange("INC0010001", text("checked the VPN logs"), nil)
		must(t, err)
		id, _ := preview.Get("change_id")
		token, err := service.Approve(context.Background(), s, id.(string), "operator", policy(t).Limits, clock)
		must(t, err)
		first, err := alice.CommitChange(id.(string), token)
		must(t, err)
		confirmed, _ := first.Get("confirmed")
		same(t, confirmed, true)
		again, err := alice.CommitChange(id.(string), token)
		must(t, err)
		repeat, _ := again.Get("repeat")
		same(t, repeat, true)
		var denied service.Denied
		if _, err = alice.CommitChange(id.(string), "guess"); !errors.As(err, &denied) {
			t.Fatal("a guessed token was not refused:", err)
		}
		var got []string
		for _, e := range intact(t, s) {
			got = append(got, e.Outcome)
		}
		same(t, got, []string{"previewed", "approved", "committing", "committed", "repeated", "refused"})
	}},
}

func clock() float64 { return 1_000 }

func policy(t *testing.T) *domain.ScopePolicy {
	t.Helper()
	data, err := os.ReadFile("../../config/scopes.toml")
	must(t, err)
	parsed, err := domain.ParsePolicy(data)
	must(t, err)
	return parsed
}

func serviceOn(t *testing.T, s store, change func(*domain.ScopePolicy)) *service.Service {
	t.Helper()
	backend, err := fake.New(samples.Tickets)
	must(t, err)
	rules := policy(t)
	if change != nil {
		change(rules)
	}
	return service.New(service.Config{Backend: backend, Policy: rules, State: s, User: "alice", Clock: clock, Session: "s"})
}

// together runs work n times at once, released at the same moment.
func together(n int, work func(int)) {
	var wait sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wait.Go(func() {
			<-start
			work(i)
		})
	}
	close(start)
	wait.Wait()
}

func counts(t *testing.T, s store, window, forget float64, want []int, keys ...ports.RateKey) {
	t.Helper()
	got, err := s.CountCalls(keys, window, forget)
	must(t, err)
	same(t, got, want)
}

func approvers(t *testing.T, s store, id string, want ...string) {
	t.Helper()
	got, err := s.Approvals(id)
	must(t, err)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func reviews(t *testing.T, s store, since float64, operator string, want ...domain.Review) {
	t.Helper()
	got, err := s.Reviews(since, operator)
	must(t, err)
	same(t, got, want)
}

func TestSQLiteKeepsTheContract(t *testing.T) {
	for _, c := range contract {
		t.Run(c.name, func(t *testing.T) {
			at := place{"sqlite", filepath.Join(t.TempDir(), "state.sqlite")}
			c.test(t, opened(t, at.kind, at.where), at)
		})
	}
}

func TestPostgresKeepsTheContract(t *testing.T) {
	needsPostgres(t)
	for _, c := range contract {
		t.Run(c.name, func(t *testing.T) {
			at := place{"postgres", newSchema(t)}
			c.test(t, opened(t, at.kind, at.where), at)
		})
	}
}

// A note can be about a person. Once its change is purged no copy of it is left in the file,
// nor in the log beside it, while the server that did it goes on running.
func TestTheTextOfAPurgedChangeIsNotLeftInTheSQLiteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	holds := func() (names []string) {
		found, err := filepath.Glob(path + "*")
		must(t, err)
		for _, name := range found {
			data, err := os.ReadFile(name)
			must(t, err)
			if strings.Contains(string(data), "checked the logs") {
				names = append(names, filepath.Base(name))
			}
		}
		return names
	}
	before, err := sqlite.Open(path)
	must(t, err)
	must(t, before.AddPending(pending("chg_1", 2_000)))
	must(t, before.Close()) // which writes the log to the file
	state, err := sqlite.Open(path)
	must(t, err)
	defer func() { _ = state.Close() }()
	must(t, state.AddPending(pending("chg_2", 3_000)))
	if got := holds(); len(got) != 2 {
		t.Fatal("the notes are not where this test looks for them, but in", got)
	}
	must(t, state.PurgePending(2_001))
	must(t, state.PurgePending(3_001))
	if got := holds(); got != nil {
		t.Error("a note is still in", got)
	}

	// While another process reads, what it reads must stay. The next preview clears it away.
	must(t, state.AddPending(pending("chg_3", 4_000)))
	db, err := sql.Open("sqlite", path)
	must(t, err)
	defer func() { _ = db.Close() }()
	reader, err := db.Begin()
	must(t, err)
	var n int
	must(t, reader.QueryRow("SELECT count(*) FROM pending").Scan(&n))
	began := time.Now()
	must(t, state.PurgePending(4_001))
	if took := time.Since(began); took > 5*time.Second || holds() == nil {
		t.Error("it waited for the reader:", took, holds())
	}
	must(t, reader.Rollback())
	must(t, state.PurgePending(4_001))
	if got := holds(); got != nil {
		t.Error("a note is still in", got)
	}
	// And the store waits for other writers as long as it did before.
	must(t, db.QueryRow("SELECT count(*) FROM pending").Scan(&n))
	writer, err := db.Begin()
	must(t, err)
	_, err = writer.Exec("DELETE FROM pending")
	must(t, err)
	go func() {
		time.Sleep(time.Second)
		_ = writer.Rollback()
	}()
	must(t, state.AddPending(pending("chg_4", 5_000)))
}

// One process that ended before it had cleared a deleted note away leaves that to the next.
func TestTheNextProcessClearsAwayWhatTheLastOneLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	last, err := sqlite.Open(path)
	must(t, err)
	defer func() { _ = last.Close() }()
	must(t, last.AddPending(pending("chg_1", 2_000)))
	db, err := sql.Open("sqlite", path)
	must(t, err)
	_, err = db.Exec("PRAGMA secure_delete = ON; DELETE FROM pending")
	must(t, errors.Join(err, db.Close())) // the other is open, so the log stays as it is
	next, err := sqlite.Open(path)
	must(t, err)
	defer func() { _ = next.Close() }()
	must(t, next.PurgePending(0)) // there is nothing to delete
	if log, err := os.Stat(path + "-wal"); err != nil || log.Size() != 0 {
		t.Error("the log was not emptied:", log.Size(), err)
	}
}
