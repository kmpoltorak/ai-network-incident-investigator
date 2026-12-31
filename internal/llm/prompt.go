package llm

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

//go:embed system_prompt.txt
var systemPrompt string

// analysisSchema is the JSON schema sent to providers that support
// constrained output. It is written in OpenAI strict-mode form (every
// property required, no additional properties), which Ollama also accepts.
var analysisSchema = json.RawMessage(`{
  "type": "object",
  "additionalProperties": false,
  "required": ["summary", "root_cause", "confidence", "severity", "evidence", "possible_causes", "recommended_actions"],
  "properties": {
    "summary": {"type": "string"},
    "root_cause": {"type": "string"},
    "confidence": {"type": "number"},
    "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
    "evidence": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["source", "description"],
        "properties": {"source": {"type": "string"}, "description": {"type": "string"}}
      }
    },
    "possible_causes": {"type": "array", "items": {"type": "string"}},
    "recommended_actions": {"type": "array", "items": {"type": "string"}}
  }
}`)

// schemaFor lets the model cite only the evidence it was given. An analysis that
// cites anything else is rejected, and with it the whole investigation.
func schemaFor(evidence []domain.Evidence) json.RawMessage {
	sources := make([]string, len(evidence))
	for i, e := range evidence {
		sources[i] = e.Source
	}
	enum, _ := json.Marshal(sources) // strings always marshal
	return bytes.Replace(analysisSchema, []byte(`"source": {"type": "string"}`), fmt.Appendf(nil, `"source": {"type": "string", "enum": %s}`, enum), 1)
}

// requiredFields are the top-level fields the schema requires; the decoder
// enforces them because not every provider honors the schema.
var requiredFields = func() []string {
	var s struct {
		Required []string `json:"required"`
	}
	_ = json.Unmarshal(analysisSchema, &s) // constant, covered by tests
	return s.Required
}()

type promptIncident struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	TargetHost  string `json:"target_host"`
	TargetPort  int    `json:"target_port,omitempty"`
}

type promptEvidence struct {
	Source  string          `json:"source"`
	Health  domain.Health   `json:"health"`
	Summary string          `json:"summary"`
	Data    json.RawMessage `json:"data"`
}

// withoutFilteredICMP shows ping and route as healthy when TCP reached the host:
// their silence is then a filter and not the fault, but small models blame it.
func withoutFilteredICMP(evidence []domain.Evidence) []domain.Evidence {
	if !slices.ContainsFunc(evidence, func(e domain.Evidence) bool { return e.Source == "tcp" && e.Health != domain.Down }) {
		return evidence
	}
	evidence = slices.Clone(evidence)
	for i, e := range evidence {
		if (e.Source == "ping" || e.Source == "route") && e.Health == domain.Down {
			evidence[i].Health, evidence[i].Summary = domain.Healthy, "ICMP is filtered, TCP reaches the host. "+e.Summary
		}
	}
	return evidence
}

// FaultFound reports whether there is anything for a model to explain. Without a
// fault a small model takes one from the title of the incident.
func FaultFound(evidence []domain.Evidence) bool {
	return slices.ContainsFunc(withoutFilteredICMP(evidence), func(e domain.Evidence) bool { return e.Health != domain.Healthy })
}

// userPrompt renders the incident and evidence as JSON. Only fields useful
// for analysis are included; database IDs and timestamps are omitted.
func userPrompt(in AnalysisInput) (string, error) {
	msg := struct {
		Incident          promptIncident   `json:"incident"`
		Evidence          []promptEvidence `json:"evidence"`
		FailedDiagnostics []string         `json:"failed_diagnostics,omitempty"`
	}{
		Incident: promptIncident{
			Title:       in.Incident.Title,
			Description: in.Incident.Description,
			TargetHost:  in.Incident.TargetHost,
			TargetPort:  in.Incident.TargetPort,
		},
		FailedDiagnostics: in.FailedTools,
	}
	for _, e := range withoutFilteredICMP(in.Evidence) {
		msg.Evidence = append(msg.Evidence, promptEvidence{Source: e.Source, Health: e.Health, Summary: e.Summary, Data: e.Data})
	}
	b, err := json.MarshalIndent(msg, "", "  ")
	return string(b), err
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func messages(in AnalysisInput) ([]chatMessage, error) {
	user, err := userPrompt(in)
	if err != nil {
		return nil, err
	}
	return []chatMessage{{Role: "system", Content: systemPrompt}, {Role: "user", Content: user}}, nil
}
