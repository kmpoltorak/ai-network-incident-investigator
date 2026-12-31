package diagnostics

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

type L7Result struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Protocol is the one expected on the port, or the one that was recognized.
	Protocol           string     `json:"protocol"`
	Answer             string     `json:"answer,omitempty"`
	HTTPStatus         int        `json:"http_status,omitempty"`
	TLSVersion         string     `json:"tls_version,omitempty"`
	CertificateExpires *time.Time `json:"certificate_expires,omitempty"`
	CertificateError   string     `json:"certificate_error,omitempty"`
	// ResponseMs includes connecting and the TLS handshake, WaitMs only the time
	// from the request, or from an open connection, to the answer.
	ResponseMs float64 `json:"response_ms"`
	WaitMs     float64 `json:"wait_ms"`
	Slow       bool    `json:"slow,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// slowAnswerMs is far above what a network adds to one question and answer.
const slowAnswerMs = 2000

func (r L7Result) result() Result {
	r.Slow = r.Error == "" && r.WaitMs > slowAnswerMs
	service := fmt.Sprintf("%s on %s:%d", r.Protocol, r.Host, r.Port)
	if r.Error != "" {
		return Result{Health: domain.Down, Summary: service + " gave no valid answer: " + r.Error, Data: r}
	}
	health := domain.Healthy
	summary := strings.TrimSpace(service+" answered "+r.Answer) + fmt.Sprintf(" in %.1f ms", r.ResponseMs)
	if r.TLSVersion != "" {
		summary += ", " + r.TLSVersion
	}
	switch {
	case r.CertificateError != "":
		health = domain.Degraded
		summary += ", certificate rejected: " + r.CertificateError
	case r.CertificateExpires != nil:
		summary += ", certificate valid until " + r.CertificateExpires.Format(time.DateOnly)
	}
	if r.Slow {
		health = domain.Degraded
		summary += fmt.Sprintf(", slow: the service took %.1f s to answer on an open connection", r.WaitMs/1000)
	}
	if r.HTTPStatus >= 500 {
		health = domain.Down
	}
	return Result{Health: health, Summary: summary, Data: r}
}

// greeting is what a service of a known protocol says first, or in reply to
// send when the client has to start. Group 1, if any, is kept as the answer.
type greeting struct {
	protocol, send string
	want           *regexp.Regexp
}

var greetings = map[int]greeting{
	21: {"FTP", "", regexp.MustCompile(`^(220[ -][^\r\n]*)\r?\n`)},
	22: {"SSH", "", regexp.MustCompile(`(?m)^(SSH-[^\r\n]+)\r?\n`)},
	25: {"SMTP", "", regexp.MustCompile(`^(220[ -][^\r\n]*)\r?\n`)},
	// The name servers of the root zone; any reply will do.
	53:   {"DNS", "\x00\x11\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01", regexp.MustCompile(`(?s)^..\x00\x01[^\x00-\x7f]`)},
	110:  {"POP3", "", regexp.MustCompile(`^(\+OK[^\r\n]*)\r?\n`)},
	143:  {"IMAP", "", regexp.MustCompile(`^(\* (?:OK|PREAUTH)[^\r\n]*)\r?\n`)},
	587:  {"SMTP", "", regexp.MustCompile(`^(220[ -][^\r\n]*)\r?\n`)},
	3306: {"MySQL", "", regexp.MustCompile(`(?s)^....\x0a([\x20-\x7e]+)\x00`)},
	5432: {"PostgreSQL", "\x00\x00\x00\x08\x04\xd2\x16\x2f", regexp.MustCompile(`^[SN]`)}, // SSLRequest
	6379: {"Redis", "PING\r\n", regexp.MustCompile(`^([+-][^\r\n]*)\r?\n`)},
}

const (
	unknownProtocol  = "unknown protocol"
	handshakeTimeout = 4 * time.Second
	bannerWait       = time.Second // on a port without an expected protocol
)

var errUnrecognized = errors.New("the port accepts connections, but the protocol was not recognized: no banner, no TLS, no HTTP")

// unexpectedAnswer is an answer of another protocol.
type unexpectedAnswer string

func (u unexpectedAnswer) Error() string { return fmt.Sprintf("unexpected answer %q", string(u)) }

// L7Tool checks that the service behind an open port speaks its protocol. It
// never logs in, follows no redirect and does not read the body of a page.
type L7Tool struct {
	Timeout time.Duration
	Roots   *x509.CertPool // nil means the CAs of the system
}

func (L7Tool) Name() string { return L7 }

func (l L7Tool) Run(ctx context.Context, t Target) (Result, error) {
	if err := t.Validate(); err != nil {
		return Result{}, err
	}
	if t.Port == 0 {
		return Result{}, errors.New("l7 check requires a port")
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := l.probe(probeCtx, t)
	r.Host, r.Port = t.Host, t.Port
	var other unexpectedAnswer
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return Result{}, fmt.Errorf("l7 check: %w", ctx.Err())
	case errors.Is(err, errUnrecognized):
		return Result{}, err
	case errors.As(err, &other):
		r.Error = other.Error()
	case probeCtx.Err() != nil:
		r.Error = fmt.Sprintf("no answer in %s", timeout)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		r.Error = "connection closed without an answer"
	default:
		r.Error = truncate(err.Error(), 200)
	}
	return r.result(), nil
}

// probe talks the protocol expected on the port. On any other port it finds out
// what answers: a banner, then HTTPS, then HTTP.
func (l L7Tool) probe(ctx context.Context, t Target) (L7Result, error) {
	if g, ok := greetings[t.Port]; ok {
		return greet(ctx, t, g)
	}
	switch t.Port {
	case 80:
		return l.web(ctx, t, "http")
	case 443:
		return l.web(ctx, t, "https")
	}

	bannerCtx, cancel := context.WithTimeout(ctx, bannerWait)
	defer cancel()
	r, err := greet(bannerCtx, t, greetings[22]) // SSH is often moved to another port
	var other unexpectedAnswer
	switch {
	case err == nil:
		return r, nil
	case errors.As(err, &other):
		return L7Result{Protocol: unknownProtocol, Answer: string(other), ResponseMs: r.ResponseMs}, nil
	case bannerCtx.Err() == nil: // closed at once, before the client said anything
		return L7Result{Protocol: unknownProtocol}, err
	case t.Port >= 9100 && t.Port <= 9107: // a printer prints whatever it is sent
		return L7Result{}, errUnrecognized
	}

	r, err = l.web(ctx, t, "https")
	switch tlsWorks := r.TLSVersion != ""; {
	case err == nil, tlsWorks && ctx.Err() != nil:
		return r, err
	case tlsWorks: // and carries something else than HTTP
		r.Protocol = "TLS"
		return r, nil
	}
	if r, err = l.web(ctx, t, "http"); err != nil {
		return L7Result{}, errUnrecognized
	}
	return r, nil
}

// dial connects and closes the connection when ctx ends, which interrupts a
// blocked read or write.
func dial(ctx context.Context, t Target) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err == nil {
		context.AfterFunc(ctx, func() { _ = conn.Close() })
	}
	return conn, err
}

func greet(ctx context.Context, t Target, g greeting) (r L7Result, err error) {
	start := time.Now()
	r.Protocol = g.protocol
	defer func() { r.ResponseMs = msSince(start) }()
	conn, err := dial(ctx, t)
	if err != nil {
		return r, err
	}
	defer func() { _ = conn.Close() }()
	asked := time.Now()
	defer func() { r.WaitMs = msSince(asked) }()
	if _, err := io.WriteString(conn, g.send); err != nil {
		return r, err
	}
	var got []byte
	buf := make([]byte, 512)
	for len(got) < 4096 {
		var n int
		n, err = conn.Read(buf)
		got = append(got, buf[:n]...)
		if m := g.want.FindSubmatch(got); m != nil {
			if len(m) > 1 {
				r.Answer = printable(m[1])
			}
			return r, nil
		}
		if err != nil {
			break
		}
	}
	if len(got) > 0 {
		return r, unexpectedAnswer(printable(got))
	}
	return r, err
}

func (l L7Tool) web(ctx context.Context, t Target, scheme string) (r L7Result, err error) {
	start := time.Now()
	r.Protocol = strings.ToUpper(scheme)
	defer func() { r.ResponseMs = msSince(start) }()
	conn, err := dial(ctx, t)
	if err != nil {
		return r, err
	}
	defer func() { _ = conn.Close() }()

	defaultPort := ":80"
	if scheme == "https" {
		defaultPort = ":443"
		// #nosec G402 -- certificateError verifies the certificate, so that a bad one is reported next to the HTTP answer; no secret is sent.
		tc := tls.Client(conn, &tls.Config{ServerName: t.Host, InsecureSkipVerify: true})
		tlsCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		if err := tc.HandshakeContext(tlsCtx); err != nil {
			return r, fmt.Errorf("TLS handshake: %w", err)
		}
		r.TLSVersion = tls.VersionName(tc.ConnectionState().Version)
		certs := tc.ConnectionState().PeerCertificates
		r.CertificateExpires = &certs[0].NotAfter
		r.CertificateError = l.certificateError(t.Host, certs)
		conn = tc
	}

	host := strings.TrimSuffix(net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), defaultPort)
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: scheme, Host: host, Path: "/"},
		Header: http.Header{"User-Agent": {"ai-network-incident-investigator"}},
		Close:  true,
	}
	asked := time.Now()
	defer func() { r.WaitMs = msSince(asked) }()
	if err := req.Write(conn); err != nil {
		return r, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), req)
	if err != nil {
		return r, err
	}
	_ = conn.Close() // first: closing the body would read the rest of the page
	_ = resp.Body.Close()
	r.HTTPStatus = resp.StatusCode
	r.Answer = strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	return r, nil
}

// certificateError says why a client would refuse the certificate. A target
// given as an IP address has no name to compare, so nothing is checked.
func (l L7Tool) certificateError(host string, certs []*x509.Certificate) string {
	if domain.IsIP(host) {
		return ""
	}
	opts := x509.VerifyOptions{DNSName: strings.TrimSuffix(host, "."), Roots: l.Roots, Intermediates: x509.NewCertPool()}
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return truncate(err.Error(), 200)
	}
	return ""
}

// printable keeps the first line of an answer, without control characters: it
// comes from the target and is shown to people and to the LLM.
func printable(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	line = strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return -1
		}
		return c
	}, line)
	return truncate(line, 100)
}
