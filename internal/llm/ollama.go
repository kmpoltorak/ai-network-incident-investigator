package llm

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

// maxAnswerTokens is several times a normal answer. Without a limit a small model
// that starts to repeat itself goes on until the request times out.
const maxAnswerTokens = 1500

// OllamaProvider calls a local Ollama server, constraining output with the
// analysis JSON schema via the "format" field.
type OllamaProvider struct {
	baseURL string
	model   string
	client  *http.Client
}

func NewOllamaProvider(baseURL, model string, timeout time.Duration) *OllamaProvider {
	return &OllamaProvider{baseURL: baseURL, model: model, client: &http.Client{Timeout: timeout}}
}

func (p *OllamaProvider) Name() string { return "ollama/" + p.model }

func (p *OllamaProvider) AnalyzeIncident(ctx context.Context, in AnalysisInput) (domain.Analysis, error) {
	msgs, err := messages(in)
	if err != nil {
		return domain.Analysis{}, err
	}
	req := map[string]any{
		"model":    p.model,
		"messages": msgs,
		"stream":   false,
		"format":   schemaFor(in.Evidence),
		"options":  map[string]any{"temperature": 0, "num_predict": maxAnswerTokens},
	}
	var resp struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason string `json:"done_reason"`
	}
	if err := postJSON(ctx, p.client, p.baseURL+"/api/chat", nil, req, &resp); err != nil {
		return domain.Analysis{}, fmt.Errorf("ollama: %w", err)
	}
	if resp.DoneReason == "length" {
		return domain.Analysis{}, fmt.Errorf("ollama: %w: no end after %d tokens", ErrInvalidOutput, maxAnswerTokens)
	}
	a, err := decodeAnalysis(resp.Message.Content)
	if err != nil {
		return domain.Analysis{}, fmt.Errorf("ollama: %w", err)
	}
	return a, nil
}
