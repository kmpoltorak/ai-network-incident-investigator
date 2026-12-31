// Package llm turns collected diagnostic evidence into a structured analysis.
// Providers only analyze data; they have no way to run tools or commands.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/config"
	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

type Provider interface {
	// Name identifies provider and model, e.g. "openai/gpt-4o-mini".
	Name() string
	AnalyzeIncident(ctx context.Context, in AnalysisInput) (domain.Analysis, error)
}

type AnalysisInput struct {
	Incident domain.Incident
	Evidence []domain.Evidence
	// FailedTools names planned diagnostics that could not run. Their
	// absence from Evidence is not a healthy result.
	FailedTools []string
}

// FromConfig builds the provider selected by LLM_PROVIDER. Config
// validation guarantees the provider name and required credentials.
func FromConfig(cfg config.Config) Provider {
	switch cfg.LLMProvider {
	case "openai":
		return NewOpenAIProvider(cfg.OpenAIBaseURL, cfg.OpenAIAPIKey, cfg.LLMModel, cfg.LLMTimeout)
	case "ollama":
		return NewOllamaProvider(cfg.OllamaBaseURL, cfg.LLMModel, cfg.LLMTimeout)
	default:
		return RulesProvider{}
	}
}

// ErrInvalidOutput marks responses that are not a well-formed analysis.
var ErrInvalidOutput = errors.New("invalid model output")

// decodeAnalysis strictly parses model output. Markdown code fences are
// tolerated because some local models add them despite instructions.
func decodeAnalysis(content string) (domain.Analysis, error) {
	s := strings.TrimSpace(content)
	if strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```json")
		s = strings.TrimPrefix(s, "```")
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	var a domain.Analysis
	if err := dec.Decode(&a); err != nil {
		return domain.Analysis{}, fmt.Errorf("%w: %w", ErrInvalidOutput, err)
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return domain.Analysis{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidOutput)
	}
	// A missing field would silently decode to its zero value (confidence 0,
	// possible_causes null), so require every schema field explicitly.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(s), &fields) // already decoded successfully above
	for _, k := range requiredFields {
		if v, ok := fields[k]; !ok || string(v) == "null" {
			return domain.Analysis{}, fmt.Errorf("%w: field %q is missing or null", ErrInvalidOutput, k)
		}
	}
	return a, nil
}

// newClient waits up to timeout for a whole answer, but gives up early on a server
// that is switched off, so that the rules can take over.
func newClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	return &http.Client{Timeout: timeout, Transport: transport}
}

// postJSON sends body to url and decodes a 2xx JSON response into out.
// Error bodies are never included in the error: it is logged, stored and
// returned to API clients, and the body may echo prompts or credentials.
func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		if id := resp.Header.Get("X-Request-Id"); safeRequestID.MatchString(id) {
			return fmt.Errorf("unexpected status %d (provider request id %s)", resp.StatusCode, id)
		}
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: decode response envelope: %w", ErrInvalidOutput, err)
	}
	return nil
}

var safeRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
