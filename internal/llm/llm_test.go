package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

const validJSON = `{"summary":"s","root_cause":"r","confidence":0.7,"severity":"high",
"evidence":[{"source":"ping","description":"d"}],"possible_causes":["c"],"recommended_actions":["a"]}`

func TestDecodeAnalysis(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"plain", validJSON, false},
		{"fenced", "```json\n" + validJSON + "\n```", false},
		{"bare fence", "```\n" + validJSON + "\n```", false},
		{"unknown field", `{"summary":"s","hacked":true}`, true},
		{"trailing object", validJSON + `{"x":1}`, true},
		{"trailing bracket", validJSON + `]`, true},
		{"trailing brace", validJSON + `}`, true},
		{"trailing whitespace", validJSON + "\n\t ", false},
		{"missing confidence", strings.Replace(validJSON, `"confidence":0.7,`, "", 1), true},
		{"null possible causes", strings.Replace(validJSON, `["c"]`, "null", 1), true},
		{"missing possible causes", strings.Replace(validJSON, `"possible_causes":["c"],`, "", 1), true},
		{"prose", "The root cause is DNS.", true},
		{"empty", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := decodeAnalysis(tt.in)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidOutput) {
					t.Fatalf("want ErrInvalidOutput, got %v", err)
				}
				return
			}
			if err != nil || a.RootCause != "r" || a.Confidence != 0.7 {
				t.Fatalf("a=%+v err=%v", a, err)
			}
		})
	}
}

func sampleInput() AnalysisInput {
	return AnalysisInput{
		Incident: domain.Incident{ID: "secret-db-id", Title: "Link flapping", TargetHost: "gw.example.net", TargetPort: 443},
		Evidence: []domain.Evidence{{ID: "ev-id", Source: "ping", Health: domain.Degraded, Summary: "18% loss",
			Data: json.RawMessage(`{"packet_loss_percent":18}`)}},
	}
}

// citable digs out the sources that a request's schema allows as evidence.
func citable(t *testing.T, schema any) []any {
	t.Helper()
	b, _ := json.Marshal(schema)
	var s struct {
		Properties struct {
			Evidence struct {
				Items struct {
					Properties struct{ Source struct{ Enum []any } }
				}
			}
		}
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s.Properties.Evidence.Items.Properties.Source.Enum
}

func TestUserPromptContainsEvidenceOnly(t *testing.T) {
	p, err := userPrompt(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Link flapping", "gw.example.net", `"packet_loss_percent": 18`, `"health": "degraded"`} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q:\n%s", want, p)
		}
	}
	if strings.Contains(p, "secret-db-id") || strings.Contains(p, "ev-id") {
		t.Error("prompt leaks internal IDs")
	}
}

func TestOpenAIProvider(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || r.Header.Get("Authorization") != "Bearer sk-test" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		content, _ := json.Marshal(validJSON)
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":` + string(content) + `}}]}`))
	}))
	defer srv.Close()

	p := NewOpenAIProvider(srv.URL, "sk-test", "gpt-test", 5*time.Second)
	a, err := p.AnalyzeIncident(context.Background(), sampleInput())
	if err != nil || a.RootCause != "r" {
		t.Fatalf("a=%+v err=%v", a, err)
	}
	rf := got["response_format"].(map[string]any)
	js := rf["json_schema"].(map[string]any)
	if rf["type"] != "json_schema" || js["strict"] != true || got["model"] != "gpt-test" {
		t.Fatalf("request not using strict schema: %v", got)
	}
	if sources := citable(t, js["schema"]); !slices.Equal(sources, []any{"ping"}) {
		t.Fatalf("the model may cite %v, want only the collected ping", sources)
	}
	if p.Name() != "openai/gpt-test" {
		t.Fatalf("name = %s", p.Name())
	}
}

func TestOpenAIProviderErrors(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		body        string
		wantInvalid bool
	}{
		{"server error", 500, `{"error":{"message":"boom"}}`, false},
		{"unauthorized", 401, `{"error":{"message":"bad key"}}`, false},
		{"no choices", 200, `{"choices":[]}`, true},
		{"refusal", 200, `{"choices":[{"message":{"refusal":"I can't"}}]}`, true},
		{"truncated", 200, `{"choices":[{"finish_reason":"length","message":{"content":"{"}}]}`, true},
		{"prose content", 200, `{"choices":[{"message":{"content":"It is DNS."}}]}`, true},
		{"broken envelope", 200, `not json`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			_, err := NewOpenAIProvider(srv.URL, "k", "m", time.Second).AnalyzeIncident(context.Background(), sampleInput())
			if err == nil {
				t.Fatal("expected error")
			}
			if errors.Is(err, ErrInvalidOutput) != tt.wantInvalid {
				t.Fatalf("ErrInvalidOutput=%t, want %t: %v", errors.Is(err, ErrInvalidOutput), tt.wantInvalid, err)
			}
		})
	}
}

func TestProviderErrorBodyNotLeaked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "req_123")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad key FAKE-SECRET"}`))
	}))
	defer srv.Close()
	_, err := NewOpenAIProvider(srv.URL, "k", "m", time.Second).AnalyzeIncident(context.Background(), sampleInput())
	if err == nil || strings.Contains(err.Error(), "FAKE-SECRET") || !strings.Contains(err.Error(), "401") ||
		!strings.Contains(err.Error(), "req_123") {
		t.Fatalf("err = %v", err)
	}
}

func TestRequiredFieldsMatchSchema(t *testing.T) {
	if len(requiredFields) != 7 {
		t.Fatalf("requiredFields = %v", requiredFields)
	}
}

func TestProviderTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	start := time.Now()
	_, err := NewOllamaProvider(srv.URL, "m", 100*time.Millisecond).AnalyzeIncident(context.Background(), sampleInput())
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("timeout not enforced: err=%v elapsed=%s", err, time.Since(start))
	}
}

func TestOllamaProvider(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		content, _ := json.Marshal("```json\n" + validJSON + "\n```")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + string(content) + `},"done":true}`))
	}))
	defer srv.Close()

	a, err := NewOllamaProvider(srv.URL, "llama3.1", time.Second).AnalyzeIncident(context.Background(), sampleInput())
	if err != nil || a.Severity != domain.SeverityHigh {
		t.Fatalf("a=%+v err=%v", a, err)
	}
	if limit, _ := got["options"].(map[string]any)["num_predict"].(float64); limit <= 0 {
		t.Fatalf("no limit on the length of the answer: %v", got["options"])
	}
	if got["stream"] != false || got["format"] == nil {
		t.Fatalf("request missing stream=false or format schema: %v", got)
	}
	if sources := citable(t, got["format"]); !slices.Equal(sources, []any{"ping"}) {
		t.Fatalf("the model may cite %v, want only the collected ping", sources)
	}
	msgs := got["messages"].([]any)
	if len(msgs) != 2 || !strings.Contains(msgs[0].(map[string]any)["content"].(string), "network incident analyst") {
		t.Fatalf("system prompt not sent: %v", msgs)
	}
}

func TestFilteredICMPIsNoFault(t *testing.T) {
	silent := []domain.Evidence{ev("ping", domain.Down, ""), ev("route", domain.Down, "")}
	for _, tt := range []struct {
		name  string
		rest  []domain.Evidence
		icmp  domain.Health // what the model reads for ping and route
		fault bool
	}{
		{"tcp healthy", []domain.Evidence{ev("tcp", domain.Healthy, ""), ev("l7", domain.Healthy, "")}, domain.Healthy, false},
		{"tcp slow", []domain.Evidence{ev("tcp", domain.Degraded, "")}, domain.Healthy, true},
		{"service down", []domain.Evidence{ev("tcp", domain.Healthy, ""), ev("l7", domain.Down, "")}, domain.Healthy, true},
		{"tcp down", []domain.Evidence{ev("tcp", domain.Down, "")}, domain.Down, true},
		{"no tcp check", nil, domain.Down, true},
	} {
		evidence := slices.Concat(silent, tt.rest)
		prompt, err := userPrompt(AnalysisInput{Evidence: evidence})
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Evidence []promptEvidence }
		if err := json.Unmarshal([]byte(prompt), &got); err != nil {
			t.Fatal(err)
		}
		if got.Evidence[0].Health != tt.icmp || got.Evidence[1].Health != tt.icmp || FaultFound(evidence) != tt.fault {
			t.Errorf("%s: ping %s, route %s, fault %t", tt.name, got.Evidence[0].Health, got.Evidence[1].Health, FaultFound(evidence))
		}
		if evidence[0].Health != domain.Down {
			t.Errorf("%s: the stored evidence was changed", tt.name)
		}
	}
}

func TestOllamaAnswerWithoutEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		content, _ := json.Marshal(validJSON)
		_, _ = w.Write([]byte(`{"message":{"content":` + string(content) + `},"done":true,"done_reason":"length"}`))
	}))
	defer srv.Close()
	_, err := NewOllamaProvider(srv.URL, "m", time.Second).AnalyzeIncident(context.Background(), sampleInput())
	if !errors.Is(err, ErrInvalidOutput) || !strings.Contains(err.Error(), "no end") {
		t.Fatalf("err = %v", err)
	}
}

func ev(source string, h domain.Health, data string) domain.Evidence {
	if data == "" {
		data = "{}"
	}
	return domain.Evidence{Source: source, Health: h, Summary: source + " " + string(h), Data: json.RawMessage(data)}
}

func TestRulesProvider(t *testing.T) {
	tests := []struct {
		name      string
		evidence  []domain.Evidence
		rootCause string
		severity  domain.Severity
	}{
		{"dns down wins", []domain.Evidence{ev("dns", domain.Down, ""), ev("ping", domain.Down, ""), ev("tcp", domain.Down, "")},
			"DNS resolution failure", domain.SeverityHigh},
		{"host unreachable", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Down, "")},
			"Host unreachable", domain.SeverityCritical},
		{"port closed", []domain.Evidence{ev("ping", domain.Healthy, ""), ev("tcp", domain.Down, "")},
			"TCP connectivity failure: service port unreachable", domain.SeverityHigh},
		{"icmp filtered", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Healthy, "")},
			"ICMP filtered; no connectivity fault detected", domain.SeverityLow},
		{"packet loss", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":18}`), ev("tcp", domain.Healthy, "")},
			"Packet loss on the network path", domain.SeverityHigh},
		{"minor loss", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":2}`)},
			"Packet loss on the network path", domain.SeverityMedium},
		{"latency", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":0}`)},
			"High network latency", domain.SeverityMedium},
		{"healthy", []domain.Evidence{ev("dns", domain.Healthy, ""), ev("ping", domain.Healthy, "")},
			"No network-layer fault detected", domain.SeverityLow},
		{"service error", []domain.Evidence{ev("ping", domain.Healthy, ""), ev("tcp", domain.Healthy, ""), ev("l7", domain.Down, `{"http_status":503}`)},
			"Application error: HTTP 503", domain.SeverityHigh},
		{"service silent", []domain.Evidence{ev("ping", domain.Healthy, ""), ev("tcp", domain.Healthy, ""), ev("l7", domain.Down, `{"error":"no answer in 8s"}`)},
			"Service does not answer on an open port", domain.SeverityHigh},
		// Neither filtered ICMP nor some packet loss explains an HTTP error.
		{"service error, icmp filtered", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Down, `{"http_status":502}`)},
			"Application error: HTTP 502", domain.SeverityHigh},
		{"service error, packet loss", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":25}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Down, `{"http_status":500}`)},
			"Application error: HTTP 500", domain.SeverityHigh},
		{"bad certificate", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Degraded, `{"http_status":200,"certificate_error":"expired"}`)},
			"TLS certificate not accepted", domain.SeverityMedium},
		{"bad certificate, packet loss", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":18}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Degraded, `{"http_status":200,"certificate_error":"expired"}`)},
			"Packet loss on the network path", domain.SeverityHigh},
		{"slow service, icmp filtered", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Degraded, `{"http_status":200,"slow":true}`)},
			"Slow application response", domain.SeverityMedium},
		{"slow service, slow network", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":0}`), ev("tcp", domain.Degraded, ""), ev("l7", domain.Degraded, `{"http_status":200,"slow":true}`)},
			"Slow application response", domain.SeverityMedium},
		// Lost packets are sent again, which alone makes an answer slow.
		{"slow service, packet loss", []domain.Evidence{ev("ping", domain.Degraded, `{"packet_loss_percent":18}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Degraded, `{"http_status":200,"slow":true}`)},
			"Packet loss on the network path", domain.SeverityHigh},
		{"slow service, bad certificate", []domain.Evidence{ev("ping", domain.Healthy, ""), ev("tcp", domain.Healthy, ""), ev("l7", domain.Degraded, `{"http_status":200,"slow":true,"certificate_error":"expired"}`)},
			"TLS certificate not accepted", domain.SeverityMedium},
		{"icmp filtered, service answers", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Healthy, ""), ev("l7", domain.Healthy, `{"http_status":200}`)},
			"ICMP filtered; no connectivity fault detected", domain.SeverityLow},
		// Slow but working TCP proves the host is reachable.
		{"icmp filtered, slow tcp", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`), ev("tcp", domain.Degraded, "")},
			"ICMP filtered; no connectivity fault detected", domain.SeverityLow},
		// No TCP evidence must not be read as "TCP down".
		{"ping down, no tcp", []domain.Evidence{ev("ping", domain.Down, `{"packet_loss_percent":100}`)},
			"Host possibly unreachable (ICMP only)", domain.SeverityHigh},
		{"partial evidence", []domain.Evidence{ev("dns", domain.Healthy, "")},
			"No fault in the collected evidence; diagnostics incomplete", domain.SeverityLow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := AnalysisInput{Incident: domain.Incident{TargetHost: "h", TargetPort: 5432}, Evidence: tt.evidence}
			if tt.name == "partial evidence" {
				in.FailedTools = []string{"ping", "tcp"}
			}
			a, err := RulesProvider{}.AnalyzeIncident(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if a.RootCause != tt.rootCause || a.Severity != tt.severity {
				t.Fatalf("got %q/%s, want %q/%s", a.RootCause, a.Severity, tt.rootCause, tt.severity)
			}
			var sources []string
			for _, e := range tt.evidence {
				sources = append(sources, e.Source)
			}
			if err := a.Validate(sources); err != nil {
				t.Fatalf("rules output fails validation: %v", err)
			}
		})
	}
	// A host that does not answer: the report says how far the path goes.
	a, err := RulesProvider{}.AnalyzeIncident(context.Background(), AnalysisInput{Evidence: []domain.Evidence{
		ev("ping", domain.Down, ""), {Source: "route", Health: domain.Down, Summary: "last answer from hop 3"}, ev("tcp", domain.Down, "")}})
	if err != nil || !strings.Contains(a.Summary, "last answer from hop 3") {
		t.Fatalf("got %q, %v", a.Summary, err)
	}
	if _, err := (RulesProvider{}).AnalyzeIncident(context.Background(), AnalysisInput{}); err == nil {
		t.Fatal("no-evidence input accepted")
	}
}
