# AI Network Incident Investigator

[![CI](https://github.com/kmpoltorak/ai-network-incident-investigator/actions/workflows/ci.yml/badge.svg)](https://github.com/kmpoltorak/ai-network-incident-investigator/actions/workflows/ci.yml)

A Go service for first-line triage of network incidents. You report an
incident such as "Warehouse WAW-01 has intermittent connectivity"; it runs a
fixed set of checks along the whole path to the target, from layer 3 to layer 7
(DNS, ping, route, TCP, the answer of the service), stores every result as
evidence, and has an LLM or a built-in rules engine turn that evidence into a
validated report: root cause, confidence, severity, possible causes and actions. It runs fully offline with simulated diagnostics and the rules engine.

```text
$ ID=$(curl -s -X POST localhost:8080/api/v1/incidents -H 'Content-Type: application/json' \
    -d @docs/examples/packet_loss.json | jq -r .id)
$ curl -s -X POST localhost:8080/api/v1/incidents/$ID/investigate -H 'Content-Type: application/json' \
    -d '{"scenario":"packet_loss"}' | jq '{status: .investigation.status, evidence: [.evidence[] | "\(.source) \(.health): \(.summary)"], root_cause: .report.analysis.root_cause, confidence: .report.analysis.confidence, severity: .report.analysis.severity}'
{
  "status": "completed",
  "evidence": [
    "dns healthy: gw.waw01.example.net resolved to 10.20.30.40",
    "ping degraded: 18% packet loss, avg latency 47.2 ms",
    "route healthy: path complete, hops: 4 (192.0.2.1 → 198.51.100.9 → * → 10.20.30.40)",
    "tcp healthy: TCP gw.waw01.example.net:443 reachable, handshake 51.3 ms",
    "l7 healthy: HTTPS on gw.waw01.example.net:443 answered 200 OK in 164.9 ms, TLS 1.3"
  ],
  "root_cause": "Packet loss on the network path",
  "confidence": 0.8,
  "severity": "high"
}
```

- The application picks the diagnostics, their arguments and order from a hard-coded allowlist (`dns`, `ping`, `route`, `tcp`, `l7`); the LLM only analyzes and cannot run anything. `ping` runs with fixed argv, no shell.
- LLM output is decoded strictly and validated; an analysis that cites a diagnostic that was not collected is rejected and never stored.
- A model that is switched off, too slow or wrong does not cost the report: the rules write it, and the investigation keeps the reason in `error`. The page shows for every report whether an LLM wrote it and which model.
- A diagnostic that fails to run is recorded and passed to the analyzer as missing, never read as healthy.
- Executions, evidence and the report are stored in one transaction. On `SIGTERM` running investigations are saved as `failed` with the evidence so far; investigations orphaned by a crash are marked `failed` at startup.
- When no diagnostic could run or the investigation was interrupted, the API answers `502` and still returns what was stored.

## Install

Binaries for Linux and macOS (amd64, arm64) are in
[Releases](https://github.com/kmpoltorak/ai-network-incident-investigator/releases), and
`ghcr.io/kmpoltorak/ai-network-incident-investigator` is an image for amd64 and arm64.
To build and run it here, you need Docker with Compose v2:

```bash
git clone https://github.com/kmpoltorak/ai-network-incident-investigator.git
cd ai-network-incident-investigator
cp .env.example .env
```

## Quick start

```bash
docker compose up --build
```

Open http://localhost:8080, pick a sample (packet loss, DNS, TCP or App), create the
incident and click **Run investigation**. Optional profiles:

```bash
LLM_PROVIDER=ollama docker compose --profile ollama up --build   # Ollama, pulls qwen2.5:3b (1.9 GB)
docker compose --profile monitoring up --build                   # Prometheus :9090, Grafana :3000
```

Without Docker (Go 1.27 and PostgreSQL): set `DATABASE_URL` in `.env`, then
`make web` (optional, embeds the UI) and `make run`.

## Configuration

Environment variables. Invalid values stop startup with a message naming every
bad variable.

| Variable | Default | Meaning |
|---|---|---|
| `APP_ENV` | `development` | `development` or `production` |
| `HTTP_PORT` | `8080` | listen port |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `DATABASE_URL` | required | PostgreSQL connection string |
| `LLM_PROVIDER` | `rules` | `rules`, `openai`, `ollama` |
| `LLM_MODEL` | per provider | `gpt-4o-mini` (openai), `qwen2.5:3b` (ollama) |
| `LLM_TIMEOUT` | `60s` | per LLM request, then the rules write the report; a server that is switched off is given up after 5 s |
| `OPENAI_API_KEY` | | required for `openai` |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | any OpenAI-compatible endpoint |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server |
| `SIMULATION_ENABLED` | `true` | simulated diagnostics |
| `SIMULATION_SCENARIO` | `healthy` | default scenario |
| `INVESTIGATION_TIMEOUT` | `90s` | whole investigation |
| `MAX_CONCURRENT_INVESTIGATIONS` | `4` | more get `429` with `Retry-After` |

**Simulation.** Scenarios return fixed values in the same types as the real tools:

| Scenario | dns | ping | tcp | l7 |
|---|---|---|---|---|
| `healthy` | resolves | 0% loss, 12.4 ms | reachable, 14.1 ms | HTTPS 200 |
| `packet_loss` | resolves | 18% loss, 47.2 ms | reachable, 51.3 ms | HTTPS 200 |
| `dns_failure` | NXDOMAIN | healthy | healthy | HTTPS 200 |
| `tcp_failure` | resolves | healthy | connection refused | skipped |
| `app_failure` | resolves | healthy | healthy | HTTPS 503 |
| `app_slow` | resolves | healthy | healthy | HTTPS 200 after a wait of 5242.3 ms |
| `high_latency` | resolves | 0% loss, 381.6 ms | reachable, 395.2 ms | HTTPS 200 in 1190.4 ms |

`route` always shows the same complete path. Pick a scenario per investigation
with `{"scenario": "..."}`; outside simulation mode that returns `400`. With
`SIMULATION_ENABLED=false` the checks probe the real target, and the web page
offers no scenarios and no samples, whose hosts are made up.

**Providers.** `rules` (default, no network) triages in order: resolution,
reachability, port, answer of the service, packet loss, certificate, slow
service, ICMP filtering, latency, and concludes only from checks that ran. `openai` uses Chat Completions with a strict JSON
schema; `ollama` uses `/api/chat` with the schema in `format`. Both run at
temperature 0 with the prompt in
[internal/llm/system_prompt.txt](internal/llm/system_prompt.txt). They are asked only when a
check found a fault; otherwise the rules write the report, because a small model would take a
fault from the title of the incident. Silent `ping` and `route` are no fault when TCP
reaches the host: ICMP is then filtered.

## Checks

They run in this order. `dns` is skipped for an IP address, `tcp` and `l7`
without a port, and `l7` when the port is closed.

| Check | Layer | What it does | What it finds |
|---|---|---|---|
| `dns` | L7 | asks the resolver of the system | no such name, resolver that does not answer |
| `ping` | L3 | 4 packets | host down, packet loss, latency above 150 ms |
| `route` | L3 | one ping for every TTL from 1 to 30, at the same time | the routers on the way, where the path ends, "unreachable" answers of routers |
| `tcp` | L4 | handshake, no payload | closed or filtered port, handshake above 150 ms |
| `l7` | L5–L7 | asks the service in its own protocol | error or silence behind an open port, answer that takes over 2 s, bad TLS certificate, wrong service on the port |

`l7` expects the usual protocol on ports 21 (FTP), 22 (SSH), 25 and 587 (SMTP),
53 (DNS), 80 (HTTP), 110 (POP3), 143 (IMAP), 443 (HTTPS), 3306 (MySQL), 5432
(PostgreSQL) and 6379 (Redis). On any other port it finds out what answers: a
banner, then HTTPS, then HTTP. If nothing does, the check counts as not done, not
as a fault. It never logs in. Over HTTP it sends `GET /`, follows no redirect and
does not read the page; status 500 and above is a failure, 4xx is an answer. The
certificate is checked for its dates, name and issuer, for an IP address not at
all. Nothing is sent to ports 9100–9107, because a printer would print it.

A service is slow when it takes over 2 s to answer on an open connection. The time
to connect and the TLS handshake do not count, so a slow network alone is not
reported as a slow service. No answer in 8 s is a fault.

## API

| Method | Path | Success | Errors |
|---|---|---|---|
| POST | `/api/v1/incidents` | 201 + `Location` | 400, 413 |
| GET | `/api/v1/incidents?limit=&offset=` (limit ≤ 100, newest first) | 200 | 400 |
| GET | `/api/v1/incidents/{id}` | 200 | 400, 404 |
| DELETE | `/api/v1/incidents/{id}` (with its investigations and reports, no undo) | 204 | 400, 404 |
| POST | `/api/v1/incidents/{id}/investigate` (body optional) | 201 | 400, 404, 429, 502 |
| GET | `/api/v1/incidents/{id}/report` (latest completed) | 200 | 404 |
| GET | `/health`, `/ready` (database ping, `scenarios` the server accepts), `/metrics` | 200 | 503 (`/ready`) |

Errors look like `{"error": {"code": "...", "message": "..."}, "request_id": "..."}`.
Requests are strict JSON (unknown fields rejected, 1 MiB limit) and the target
must be an RFC 1123 hostname or an IP. `X-Request-ID` and `traceparent` are
validated and echoed or generated. Logs are JSON with request, trace,
incident and investigation IDs; secrets are redacted. The `monitoring` profile
provisions a Grafana dashboard from [deployments/grafana/](deployments/grafana/).

**Kubernetes.** [deployments/kubernetes/](deployments/kubernetes/) (kustomize)
has the Namespace, ConfigMap, Deployment (2 replicas), Service and Ingress;
PostgreSQL is external. Create the secret first (shape in
`secret.example.yaml`, which is not in the kustomization):

```bash
kubectl create namespace incident-investigator
kubectl -n incident-investigator create secret generic incident-investigator \
  --from-literal=DATABASE_URL='postgres://user:pass@host:5432/investigator?sslmode=require' \
  --from-literal=OPENAI_API_KEY=
kubectl apply -k deployments/kubernetes
```

The container runs as UID 10001 with a read-only root filesystem, no
capabilities and `no-new-privileges` (plus `RuntimeDefault` seccomp in
Kubernetes); ICMP works through unprivileged ping sockets.

## Limitations

- The service probes whatever host a user gives it, and there is no authentication or target allowlist. Deploy it where that is acceptable.
- Per-client rate limiting is left to the ingress.
- Investigations are synchronous and the tools run one after another.
- `route` sends one ICMP packet per hop: a router that does not answer it shows as `*`, a firewall that treats TCP differently is not visible, and there is no loss or latency per hop. No path MTU, interface counters, BGP or syslog either.
- A certificate from a private CA is reported as rejected unless the system running the service trusts that CA.
- The live AI evaluation was run on Ollama 0.40.26 with a GPU, a few seconds per case: `qwen2.5:3b`, `qwen2.5:7b` and `phi4-mini` name the fault in all 8 cases, `llama3.2` in 6. It checks key words, not how good the advice is; a 3B model can still name a wrong device. The OpenAI client is tested against a fake server.
- The Kubernetes manifests were checked on minikube v1.34 only.

## Development

```bash
make test               # unit tests with the race detector
make test-integration   # starts a disposable PostgreSQL container, runs integration tests
make lint               # gofmt, go vet, golangci-lint
LLM_PROVIDER=ollama LLM_TIMEOUT=150s go test -tags eval -v ./internal/investigation/   # live AI evaluation
```

Unit tests cover config, host validation, parsing of ping and route output
(Linux, macOS, for ping also BusyBox), each check, `l7` against local servers
(all its protocols, silence, bad certificates), the simulation, analysis validation and strict decoding, the
OpenAI and Ollama clients against `httptest` servers, the engine with an
in-memory store (tool failures, a model that fails, cancellation, shutdown,
concurrency limit) and the HTTP handlers. Integration tests (`-tags integration`)
run migrations up and down and the full API against real PostgreSQL. A
deterministic evaluation runs every scenario through the rules provider and
checks the root-cause category. CI also runs `govulncheck`, `npm audit` and a
Docker build. Docker build record artifacts expire after three days.

Built with an AI coding assistant. I wrote the spec and reviewed every change.

## License

MIT, see [LICENSE](LICENSE).
