package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/diagnostics"
	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
	"github.com/kmpoltorak/ai-network-incident-investigator/internal/llm"
	"github.com/kmpoltorak/ai-network-incident-investigator/internal/observability"
)

type memStore struct {
	mu        sync.Mutex
	incidents map[string]domain.Incident
	finished  []domain.InvestigationRecord
	finishErr error // context error observed at save time
}

func newMemStore(incs ...domain.Incident) *memStore {
	s := &memStore{incidents: map[string]domain.Incident{}}
	for _, i := range incs {
		s.incidents[i.ID] = i
	}
	return s
}

func (s *memStore) GetIncident(_ context.Context, id string) (domain.Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, ok := s.incidents[id]; ok {
		return i, nil
	}
	return domain.Incident{}, domain.ErrNotFound
}

func (s *memStore) CreateInvestigation(_ context.Context, inv *domain.Investigation) error {
	inv.ID = domain.NewID()
	inv.StartedAt = time.Now()
	return nil
}

func (s *memStore) FinishInvestigation(ctx context.Context, rec domain.InvestigationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finished = append(s.finished, rec)
	s.finishErr = ctx.Err()
	return nil
}

type fakeProvider struct {
	analysis domain.Analysis
	err      error
	block    chan struct{}
	calls    int
}

func (f *fakeProvider) Name() string { return "fake/test" }

func (f *fakeProvider) AnalyzeIncident(ctx context.Context, _ llm.AnalysisInput) (domain.Analysis, error) {
	f.calls++
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return domain.Analysis{}, ctx.Err()
		}
	}
	return f.analysis, f.err
}

// enteringProvider signals when analysis starts.
type enteringProvider struct {
	*fakeProvider
	entered chan struct{}
}

func (p enteringProvider) AnalyzeIncident(ctx context.Context, in llm.AnalysisInput) (domain.Analysis, error) {
	close(p.entered)
	return p.fakeProvider.AnalyzeIncident(ctx, in)
}

type failingTool struct{ name string }

func (f failingTool) Name() string { return f.name }
func (f failingTool) Run(context.Context, diagnostics.Target) (diagnostics.Result, error) {
	return diagnostics.Result{}, errors.New("ping: executable file not found")
}

type staticToolbox map[string]diagnostics.Tool

func (s staticToolbox) Tools(string) (map[string]diagnostics.Tool, string, error) { return s, "", nil }
func (s staticToolbox) Scenarios() []string                                       { return []string{} }

var incident = domain.Incident{ID: "inc-1", Title: "Warehouse WAW-01 has intermittent connectivity",
	TargetHost: "gw.waw01.example.net", TargetPort: 443}

// simToolbox finds a fault by default: without one the provider is not asked.
func simToolbox(t *testing.T) diagnostics.Toolbox {
	t.Helper()
	b, err := diagnostics.NewToolbox(true, "packet_loss")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newEngine(store Store, tb Toolbox, p llm.Provider) *Engine {
	return NewEngine(store, tb, p, slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config{Timeout: 5 * time.Second, ToolTimeout: time.Second, MaxConcurrent: 1})
}

func TestInvestigateSuccess(t *testing.T) {
	store := newMemStore(incident)
	rec, err := newEngine(store, simToolbox(t), llm.RulesProvider{}).
		Investigate(context.Background(), incident.ID, Options{Scenario: "packet_loss"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Investigation.Status != domain.InvestigationCompleted || rec.Investigation.Scenario != "packet_loss" ||
		rec.Investigation.CompletedAt == nil {
		t.Fatalf("investigation = %+v", rec.Investigation)
	}
	if len(rec.ToolExecutions) != 5 || len(rec.Evidence) != 5 || rec.Report == nil {
		t.Fatalf("executions=%d evidence=%d report=%v", len(rec.ToolExecutions), len(rec.Evidence), rec.Report)
	}
	for i, want := range []string{"dns", "ping", "route", "tcp", "l7"} {
		if rec.ToolExecutions[i].ToolName != want || rec.Evidence[i].ToolExecutionID != rec.ToolExecutions[i].ID {
			t.Fatalf("execution %d = %+v", i, rec.ToolExecutions[i])
		}
	}
	if len(store.finished) != 1 || store.finished[0].Report == nil {
		t.Fatal("record not persisted with report")
	}
}

func TestPlan(t *testing.T) {
	tests := []struct {
		inc  domain.Incident
		want []string
	}{
		{domain.Incident{TargetHost: "db.internal", TargetPort: 5432}, []string{"dns", "ping", "route", "tcp", "l7"}},
		{domain.Incident{TargetHost: "10.0.0.1", TargetPort: 5432}, []string{"ping", "route", "tcp", "l7"}},
		{domain.Incident{TargetHost: "db.internal"}, []string{"dns", "ping", "route"}},
	}
	for _, tt := range tests {
		got := plan(tt.inc)
		if len(got) != len(tt.want) {
			t.Fatalf("plan(%+v) = %v, want %v", tt.inc, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("plan(%+v) = %v, want %v", tt.inc, got, tt.want)
			}
		}
	}
}

// Without a connection there is no service to ask. A second failure for the
// same reason would only blur the report.
func TestClosedPortSkipsTheServiceCheck(t *testing.T) {
	rec, err := newEngine(newMemStore(incident), simToolbox(t), llm.RulesProvider{}).
		Investigate(context.Background(), incident.ID, Options{Scenario: "tcp_failure"})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(rec.ToolExecutions); n != 4 || rec.ToolExecutions[n-1].ToolName != "tcp" {
		t.Fatalf("executions = %+v", rec.ToolExecutions)
	}
}

// Whatever goes wrong with the model, the caller gets a report by the rules and the reason.
func TestModelFailureFallsBackToRules(t *testing.T) {
	hallucinated := domain.Analysis{Summary: "s", RootCause: "BGP session down", Confidence: 0.9, Severity: domain.SeverityHigh,
		Evidence: []domain.EvidenceReference{{Source: "bgp", Description: "neighbor down"}}, RecommendedActions: []string{"x"}}
	for name, tc := range map[string]struct {
		provider *fakeProvider
		reason   string
	}{
		"unreachable":    {&fakeProvider{err: errors.New("connection refused")}, "connection refused"},
		"invalid answer": {&fakeProvider{analysis: hallucinated}, "bgp"},
		"no answer":      {&fakeProvider{block: make(chan struct{})}, "deadline exceeded"},
	} {
		t.Run(name, func(t *testing.T) {
			store := newMemStore(incident)
			e := newEngine(store, simToolbox(t), tc.provider)
			e.cfg.Timeout = 200 * time.Millisecond
			if _, err := e.Investigate(context.Background(), incident.ID, Options{}); err != nil {
				t.Fatal(err)
			}
			saved := store.finished[0]
			if saved.Report == nil || saved.Report.Provider != (llm.RulesProvider{}).Name() ||
				!strings.Contains(saved.Report.Analysis.RootCause, "Packet loss") {
				t.Fatalf("report = %+v, want one by the rules", saved.Report)
			}
			if inv := saved.Investigation; inv.Status != domain.InvestigationCompleted ||
				!strings.Contains(inv.Error, "fake/test") || !strings.Contains(inv.Error, tc.reason) {
				t.Fatalf("investigation = %+v, want completed with the reason %q", inv, tc.reason)
			}
		})
	}
}

func TestToolFailureIsRecordedAndInvestigationContinues(t *testing.T) {
	sim, _, _ := simToolbox(t).Tools("healthy")
	tb := staticToolbox{"dns": sim["dns"], "ping": failingTool{"ping"}, "route": sim["route"], "tcp": sim["tcp"], "l7": sim["l7"]}
	rec, err := newEngine(newMemStore(incident), tb, llm.RulesProvider{}).Investigate(context.Background(), incident.ID, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ToolExecutions[1].Status != domain.ToolFailed || rec.ToolExecutions[1].Error == "" || len(rec.Evidence) != 4 {
		t.Fatalf("executions = %+v", rec.ToolExecutions)
	}
}

func TestAllToolsFailSkipsLLM(t *testing.T) {
	tb := staticToolbox{"dns": failingTool{"dns"}, "ping": failingTool{"ping"}, "tcp": failingTool{"tcp"}}
	p := &fakeProvider{}
	rec, err := newEngine(newMemStore(incident), tb, p).Investigate(context.Background(), incident.ID, Options{})
	if !errors.Is(err, ErrAnalysisFailed) || p.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, p.calls)
	}
	// The UI maps over evidence; it must serialize as [] rather than null.
	if b, _ := json.Marshal(rec); !strings.Contains(string(b), `"evidence":[]`) {
		t.Fatalf("record = %s", b)
	}
}

func TestNothingWrongSkipsLLM(t *testing.T) {
	p := &fakeProvider{analysis: domain.Analysis{RootCause: "The title says it is down"}}
	rec, err := newEngine(newMemStore(incident), simToolbox(t), p).Investigate(context.Background(), incident.ID, Options{Scenario: "healthy"})
	if err != nil || p.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, p.calls)
	}
	if r := rec.Report; r.Provider != (llm.RulesProvider{}).Name() || !strings.Contains(r.Analysis.RootCause, "No network-layer fault") {
		t.Fatalf("report = %+v", r)
	}
}

func TestShutdownInterruptsAndPersists(t *testing.T) {
	store := newMemStore(incident)
	p := enteringProvider{&fakeProvider{block: make(chan struct{})}, make(chan struct{})}
	e := newEngine(store, simToolbox(t), p)
	go func() {
		<-p.entered // diagnostics done, analysis in progress
		e.Shutdown()
	}()
	rec, err := e.Investigate(context.Background(), incident.ID, Options{})
	if !errors.Is(err, ErrAnalysisFailed) || !strings.Contains(rec.Investigation.Error, "server shutdown") {
		t.Fatalf("err = %v", err)
	}
	got := store.finished[0]
	if got.Investigation.Status != domain.InvestigationFailed || got.Report != nil || len(got.Evidence) == 0 || store.finishErr != nil {
		t.Fatalf("interrupted investigation not persisted with its evidence: %+v", got.Investigation)
	}
}

func TestInvestigateRejections(t *testing.T) {
	e := newEngine(newMemStore(incident), simToolbox(t), llm.RulesProvider{})
	if _, err := e.Investigate(context.Background(), "missing", Options{}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing incident: %v", err)
	}
	if _, err := e.Investigate(context.Background(), incident.ID, Options{Scenario: "alien_invasion"}); !errors.Is(err, ErrInvalidOptions) {
		t.Errorf("bad scenario: %v", err)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	p := &fakeProvider{block: make(chan struct{}), analysis: domain.Analysis{}}
	e := newEngine(newMemStore(incident), simToolbox(t), p)
	done := make(chan struct{})
	go func() {
		_, _ = e.Investigate(context.Background(), incident.ID, Options{})
		close(done)
	}()
	for len(e.slots) == 0 {
		time.Sleep(time.Millisecond)
	}
	if _, err := e.Investigate(context.Background(), incident.ID, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v, want ErrBusy", err)
	}
	close(p.block)
	<-done
}

func TestCanceledRequestStillPersistsFinalStatus(t *testing.T) {
	store := newMemStore(incident)
	p := &fakeProvider{block: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	_, err := newEngine(store, simToolbox(t), p).Investigate(ctx, incident.ID, Options{})
	if !errors.Is(err, ErrAnalysisFailed) {
		t.Fatalf("err = %v", err)
	}
	if store.finished[0].Investigation.Status != domain.InvestigationFailed || store.finishErr != nil {
		t.Fatal("final status must be persisted with a live context")
	}
}

func TestMetricsInitializedAtStartup(t *testing.T) {
	newEngine(newMemStore(), simToolbox(t), llm.RulesProvider{})
	// Metrics are process-global, so assert the series exist rather than their values.
	for name, tc := range map[string]struct {
		c    prometheus.Collector
		want int
	}{
		"investigations_total":             {observability.InvestigationsTotal, 2},
		"diagnostic_tool_executions_total": {observability.ToolExecutionsTotal, 15},
		"diagnostic_tool_failures_total":   {observability.ToolFailuresTotal, 5},
		"llm_failures_total":               {observability.LLMFailuresTotal, 2},
	} {
		if n := testutil.CollectAndCount(tc.c); n < tc.want {
			t.Errorf("%s: %d series, want at least %d", name, n, tc.want)
		}
	}
}

func TestMissingToolIsRecordedAsFailure(t *testing.T) {
	sim, _, _ := simToolbox(t).Tools("healthy")
	tb := staticToolbox{"dns": sim["dns"], "tcp": sim["tcp"]} // no ping
	rec, err := newEngine(newMemStore(incident), tb, llm.RulesProvider{}).Investigate(context.Background(), incident.ID, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if te := rec.ToolExecutions[1]; te.ToolName != "ping" || te.Status != domain.ToolFailed {
		t.Fatalf("ping execution = %+v", te)
	}
}

func TestZeroTimeoutUsesDefault(t *testing.T) {
	e := NewEngine(newMemStore(incident), simToolbox(t), llm.RulesProvider{}, slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})
	if _, err := e.Investigate(context.Background(), incident.ID, Options{}); err != nil {
		t.Fatalf("zero-value config must work: %v", err)
	}
}
