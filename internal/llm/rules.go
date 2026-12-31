package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

// RulesProvider is a deterministic analyzer that needs no external model.
// It makes the platform usable offline and is the baseline for evaluation
// tests. It encodes the same triage order an engineer would follow:
// name resolution, then reachability, then the port and the service behind it,
// then path quality.
type RulesProvider struct{}

func (RulesProvider) Name() string { return "rules/rules-v1" }

func (RulesProvider) AnalyzeIncident(_ context.Context, in AnalysisInput) (domain.Analysis, error) {
	if len(in.Evidence) == 0 {
		return domain.Analysis{}, fmt.Errorf("rules: no evidence to analyze")
	}
	bySource := map[string]domain.Evidence{}
	var refs []domain.EvidenceReference
	for _, e := range in.Evidence {
		bySource[e.Source] = e
		refs = append(refs, domain.EvidenceReference{Source: e.Source, Description: e.Summary})
	}
	// health is "" for a diagnostic that was not planned or failed to run, so
	// no rule draws a conclusion from a check that never happened.
	health := func(src string) domain.Health { return bySource[src].Health }
	var service struct {
		HTTPStatus       int    `json:"http_status"`
		CertificateError string `json:"certificate_error"`
		Slow             bool   `json:"slow"`
	}
	_ = json.Unmarshal(bySource["l7"].Data, &service) // stays empty when l7 did not run
	where := ""                                       // the path stops, for a host that does not answer
	if health("route") == domain.Down {
		where = fmt.Sprintf(" Route: %s.", bySource["route"].Summary)
	}

	a := domain.Analysis{Evidence: refs}
	switch {
	case health("dns") == domain.Down:
		a.Summary = fmt.Sprintf("%s cannot be resolved; clients cannot locate the service.", in.Incident.TargetHost)
		a.RootCause = "DNS resolution failure"
		a.Confidence, a.Severity = 0.9, domain.SeverityHigh
		a.PossibleCauses = []string{"missing or deleted DNS record", "misconfigured or unreachable DNS resolver", "split-horizon zone not served to this network"}
		a.RecommendedActions = []string{"query the record against each configured resolver (dig @resolver name)", "verify the record exists in the authoritative zone", "check recent DNS or DHCP resolver configuration changes"}

	case health("ping") == domain.Down && health("tcp") == domain.Down:
		a.Summary = fmt.Sprintf("%s does not answer ICMP or TCP; the host or the path to it is down.%s", in.Incident.TargetHost, where)
		a.RootCause = "Host unreachable"
		a.Confidence, a.Severity = 0.8, domain.SeverityCritical
		a.PossibleCauses = []string{"host powered off or crashed", "routing failure on the path", "firewall dropping all traffic"}
		a.RecommendedActions = []string{"check host power and console", "check the last router that the route shows and what is behind it", "review recent firewall and routing changes"}

	case health("ping") == domain.Down && health("tcp") == "":
		a.Summary = fmt.Sprintf("%s does not answer ping and no TCP check is available; the host may be down or ICMP may be filtered.%s", in.Incident.TargetHost, where)
		a.RootCause = "Host possibly unreachable (ICMP only)"
		a.Confidence, a.Severity = 0.5, domain.SeverityHigh
		a.PossibleCauses = []string{"host powered off or crashed", "routing failure on the path", "firewall dropping ICMP only"}
		a.RecommendedActions = []string{"re-run the investigation with the service port to test TCP reachability", "check the last router that the route shows and what is behind it", "check host power and console"}

	case health("tcp") == domain.Down:
		a.Summary = fmt.Sprintf("TCP port %d on %s is not accepting connections.", in.Incident.TargetPort, in.Incident.TargetHost)
		a.RootCause = "TCP connectivity failure: service port unreachable"
		a.Confidence, a.Severity = 0.85, domain.SeverityHigh
		a.PossibleCauses = []string{"service process stopped or not listening", "host or network firewall blocking the port", "service bound to a different interface or port"}
		a.RecommendedActions = []string{"check the service status and listening sockets on the host (ss -ltnp)", "review firewall rules and security groups for the port", "inspect service logs for crashes or restarts"}

	// The service gave an answer, or none at all, over a connection that works,
	// so this outweighs what is wrong with the path.
	case health("l7") == domain.Down && service.HTTPStatus > 0:
		a.Summary = fmt.Sprintf("The network path works, but the service returns an error. %s.", bySource["l7"].Summary)
		a.RootCause = fmt.Sprintf("Application error: HTTP %d", service.HTTPStatus)
		a.Confidence, a.Severity = 0.85, domain.SeverityHigh
		a.PossibleCauses = []string{"application crashed or failing behind its web server or proxy", "backend or database of the application unavailable", "service overloaded or in maintenance"}
		a.RecommendedActions = []string{"read the application and reverse proxy logs from the time of the check", "check the health of the backends behind the proxy", "review recent deployments and configuration changes of the service"}

	case health("l7") == domain.Down:
		a.Summary = fmt.Sprintf("The port accepts connections, but the service behind it does not work. %s.", bySource["l7"].Summary)
		a.RootCause = "Service does not answer on an open port"
		a.Confidence, a.Severity = 0.75, domain.SeverityHigh
		a.PossibleCauses = []string{"service process hung or overloaded", "proxy or port mapping that accepts connections while its backend is down", "another service, or other TLS settings, on this port"}
		a.RecommendedActions = []string{"check the service and its logs on the host", "check which process listens on the port (ss -ltnp)", "repeat the check by hand from the same network (curl -v, ssh -v, openssl s_client)"}

	case health("ping") == domain.Degraded && packetLoss(bySource["ping"]) > 0:
		loss := packetLoss(bySource["ping"])
		a.Summary = fmt.Sprintf("%.0f%% packet loss towards %s indicates WAN or link degradation.", loss, in.Incident.TargetHost)
		a.RootCause = "Packet loss on the network path"
		a.Confidence, a.Severity = 0.8, domain.SeverityHigh
		if loss < 5 {
			a.Confidence, a.Severity = 0.6, domain.SeverityMedium
		}
		a.PossibleCauses = []string{"physical link degradation (optics, cabling)", "congested WAN or ISP circuit", "duplex mismatch or interface errors"}
		a.RecommendedActions = []string{"check interface error and discard counters along the path", "verify ISP circuit health with the provider", "run an extended ping or MTR to locate the lossy hop"}

	case service.CertificateError != "":
		a.Summary = fmt.Sprintf("The service answers, but clients refuse its TLS certificate. %s.", bySource["l7"].Summary)
		a.RootCause = "TLS certificate not accepted"
		a.Confidence, a.Severity = 0.7, domain.SeverityMedium
		a.PossibleCauses = []string{"certificate expired and not renewed", "certificate issued for another name", "certificate signed by a private CA that this server does not know"}
		a.RecommendedActions = []string{"compare the names, dates and issuer of the certificate (openssl s_client -connect host:port -servername host)", "check the automatic renewal of the certificate", "if a private CA signs it, check that the clients trust that CA"}

	case service.Slow:
		a.Summary = fmt.Sprintf("The network path works, but the service is slow to answer. %s.", bySource["l7"].Summary)
		a.RootCause = "Slow application response"
		a.Confidence, a.Severity = 0.75, domain.SeverityMedium
		a.PossibleCauses = []string{"service overloaded or short of CPU or memory", "slow database or backend behind the service", "service waiting for a timeout, such as a DNS lookup or a dead backend"}
		a.RecommendedActions = []string{"repeat the request and compare the times (curl -w '%{time_connect} %{time_starttransfer}')", "check CPU, memory and waiting requests of the service", "look for slow queries and slow calls to backends in the logs of the service"}

	case health("ping") == domain.Down:
		// TCP connected (healthy or slow), so the host is reachable.
		a.Summary = fmt.Sprintf("%s does not answer ping but accepts TCP connections; ICMP is likely filtered.", in.Incident.TargetHost)
		a.RootCause = "ICMP filtered; no connectivity fault detected"
		a.Confidence, a.Severity = 0.6, domain.SeverityLow
		a.PossibleCauses = []string{"firewall policy dropping ICMP echo", "ICMP rate limiting on an intermediate device"}
		a.RecommendedActions = []string{"confirm whether ICMP is intentionally blocked by policy", "use TCP-based checks for monitoring this host"}

	case health("ping") == domain.Degraded || health("tcp") == domain.Degraded:
		a.Summary = fmt.Sprintf("Latency towards %s is elevated without packet loss.", in.Incident.TargetHost)
		a.RootCause = "High network latency"
		a.Confidence, a.Severity = 0.75, domain.SeverityMedium
		a.PossibleCauses = []string{"congested link or bufferbloat", "suboptimal routing path", "overloaded intermediate device"}
		a.RecommendedActions = []string{"compare latency against the historical baseline", "run MTR to find the hop where latency increases", "check link utilization on the WAN edge"}

	case len(in.FailedTools) > 0:
		a.Summary = fmt.Sprintf("The collected evidence shows no fault, but %s could not run, so the picture is incomplete.", strings.Join(in.FailedTools, ", "))
		a.RootCause = "No fault in the collected evidence; diagnostics incomplete"
		a.Confidence, a.Severity = 0.3, domain.SeverityLow
		a.PossibleCauses = []string{"fault in the area covered by the failed diagnostics", "application-level error"}
		a.RecommendedActions = []string{"fix the failed diagnostics and re-run the investigation", "check the failed checks manually from the same network"}

	default:
		a.Summary = "All diagnostics are healthy; the evidence does not show a network-layer fault. The problem may be in the application layer."
		if health("l7") == domain.Healthy {
			a.Summary = fmt.Sprintf("All diagnostics are healthy and the service answers. %s. The problem may be deeper in the application.", bySource["l7"].Summary)
		}
		a.RootCause = "No network-layer fault detected"
		a.Confidence, a.Severity = 0.5, domain.SeverityLow
		a.PossibleCauses = []string{"application-level error", "intermittent issue not present during the checks"}
		a.RecommendedActions = []string{"check application logs and error rates", "re-run the investigation while the problem is occurring"}
	}
	return a, nil
}

func packetLoss(e domain.Evidence) float64 {
	var d struct {
		PacketLossPercent float64 `json:"packet_loss_percent"`
	}
	_ = json.Unmarshal(e.Data, &d) // missing or foreign data means no known loss
	return d.PacketLossPercent
}
