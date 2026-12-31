package diagnostics

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

// serve accepts connections on ln, or on a free local port, and returns the port.
func serve(t *testing.T, ln net.Listener, handle func(net.Conn)) int {
	t.Helper()
	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				handle(conn)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// says sends text once the client has sent want, then keeps the connection open.
func says(want, text string) func(net.Conn) {
	return func(c net.Conn) {
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
			return
		}
		_, _ = io.WriteString(c, text)
		_, _ = io.Copy(io.Discard, c)
	}
}

func TestL7Greetings(t *testing.T) {
	sslRequest := "\x00\x00\x00\x08\x04\xd2\x16\x2f"
	tests := []struct {
		name         string
		port         int // whose greeting is expected
		send, answer string
		want         string // the answer, or "error"
	}{
		{"ssh", 22, "", "SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"},
		{"ssh after a notice", 22, "", "Welcome\r\nSSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"},
		{"terminal codes and length", 22, "", "SSH-2.0-\x1b[31m" + strings.Repeat("x", 300) + "\r\n", "SSH-2.0-[31m" + strings.Repeat("x", 88) + "..."},
		{"ssh refuses", 22, "", "Exceeded MaxStartups\r\n", "error"},
		{"ftp", 21, "", "220 ready\r\n", "220 ready"},
		{"smtp", 25, "", "220 mx.example.net ESMTP\r\n", "220 mx.example.net ESMTP"},
		{"smtp busy", 587, "", "421 try later\r\n", "error"},
		{"dns", 53, greetings[53].send, "\x00\x1c\x00\x01\x81\x80\x00\x01rest", ""},
		{"dns, no reply bit", 53, greetings[53].send, "\x00\x1c\x00\x01\x01\x00\x00\x01rest", "error"},
		{"pop3", 110, "", "+OK ready\r\n", "+OK ready"},
		{"imap", 143, "", "* OK IMAP4rev1\r\n", "* OK IMAP4rev1"},
		{"mysql", 3306, "", "\x4a\x00\x00\x00\x0a8.4.2\x00rest", "8.4.2"},
		{"mysql blocks the client", 3306, "", "\x4a\x00\x00\x00\xff\x6a\x04Host is not allowed", "error"},
		{"postgresql", 5432, sslRequest, "N", ""},
		{"redis", 6379, "PING\r\n", "-NOAUTH Authentication required.\r\n", "-NOAUTH Authentication required."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			r, err := greet(ctx, Target{Host: "127.0.0.1", Port: serve(t, nil, says(tt.send, tt.answer))}, greetings[tt.port])
			if tt.want == "error" {
				var other unexpectedAnswer
				if !errors.As(err, &other) || other == "" {
					t.Fatalf("got %+v, %v, want the unexpected answer", r, err)
				}
				return
			}
			if err != nil || r.Answer != tt.want {
				t.Fatalf("got %+v, %v", r, err)
			}
		})
	}
}

// certificate is self-signed for localhost.
func certificate(t *testing.T, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func webServer(t *testing.T, cert *tls.Certificate, handler http.HandlerFunc) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the search for the protocol breaks handshakes
	if cert == nil {
		srv.Start()
	} else {
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		srv.StartTLS()
	}
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

// None of these ports has an expected protocol, so the tool has to find it out.
func TestL7Tool(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" || !strings.HasPrefix(r.Host, "localhost:") && !strings.HasPrefix(r.Host, "127.0.0.1:") {
				code = http.StatusTeapot
			}
			w.Header().Set("Location", "/login")
			w.WriteHeader(code)
		}
	}
	good, roots := certificate(t, time.Now().Add(30*24*time.Hour))
	expired, expiredRoots := certificate(t, time.Now().Add(-time.Hour))
	overTLS := func(handle func(net.Conn)) int {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{good}})
		if err != nil {
			t.Fatal(err)
		}
		return serve(t, ln, handle)
	}
	silent := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

	tests := []struct {
		name     string
		host     string
		port     int
		roots    *x509.CertPool
		health   domain.Health // "" expects the tool to fail
		protocol string
		contains string // of the summary or the error
	}{
		{"http", "localhost", webServer(t, nil, status(200)), nil, domain.Healthy, "HTTP", "answered 200 OK in"},
		{"redirect not followed", "localhost", webServer(t, nil, status(302)), nil, domain.Healthy, "HTTP", "answered 302 Found in"},
		{"refused by the application", "localhost", webServer(t, nil, status(401)), nil, domain.Healthy, "HTTP", "401 Unauthorized"},
		{"http server error", "localhost", webServer(t, nil, status(503)), nil, domain.Down, "HTTP", "503 Service Unavailable"},
		{"https", "localhost", webServer(t, &good, status(200)), roots, domain.Healthy, "HTTPS", ", TLS 1.3, certificate valid until " + time.Now().Add(30*24*time.Hour).UTC().Format(time.DateOnly)},
		{"https server error", "localhost", webServer(t, &good, status(502)), roots, domain.Down, "HTTPS", "502 Bad Gateway"},
		{"untrusted certificate", "localhost", webServer(t, &good, status(200)), x509.NewCertPool(), domain.Degraded, "HTTPS", "200 OK in"},
		{"expired certificate", "localhost", webServer(t, &expired, status(200)), expiredRoots, domain.Degraded, "HTTPS", "expired"},
		{"no name to check", "127.0.0.1", webServer(t, &good, status(200)), roots, domain.Healthy, "HTTPS", "200 OK"},
		{"tls without http", "localhost", overTLS(says("", "* OK IMAP4rev1\r\n")), roots, domain.Healthy, "TLS", "certificate valid until"},
		{"tls, then silence", "localhost", overTLS(silent), roots, domain.Down, "HTTPS", "no answer in 1.5s"},
		{"ssh on another port", "localhost", serve(t, nil, says("", "SSH-2.0-dropbear\r\n")), nil, domain.Healthy, "SSH", "answered SSH-2.0-dropbear in"},
		{"other banner", "localhost", serve(t, nil, says("", "220 ready\r\n")), nil, domain.Healthy, unknownProtocol, "answered 220 ready"},
		{"closed at once", "localhost", serve(t, nil, func(net.Conn) {}), nil, domain.Down, unknownProtocol, "connection closed without an answer"},
		{"silence", "localhost", serve(t, nil, silent), nil, "", "", "protocol was not recognized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tool := L7Tool{Timeout: 1500 * time.Millisecond, Roots: tt.roots}
			res, err := tool.Run(context.Background(), Target{Host: tt.host, Port: tt.port})
			if tt.health == "" {
				if err == nil || !strings.Contains(err.Error(), tt.contains) {
					t.Fatalf("got %+v, %v", res, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			r := res.Data.(L7Result)
			if res.Health != tt.health || r.Protocol != tt.protocol || !strings.Contains(res.Summary, tt.contains) {
				t.Fatalf("got %s %q %+v", res.Health, res.Summary, r)
			}
		})
	}
	if _, err := (L7Tool{}).Run(context.Background(), Target{Host: "127.0.0.1"}); err == nil {
		t.Fatal("missing port accepted")
	}
}

// Only the wait for the answer makes a service slow, not a slow handshake.
func TestL7SlowAnswer(t *testing.T) {
	const pause = (slowAnswerMs + 100) * time.Millisecond
	cert, roots := certificate(t, time.Now().Add(30*24*time.Hour))
	page := func(status int, wait time.Duration) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(wait)
			w.WriteHeader(status)
		}
	}
	slowHandshake := httptest.NewUnstartedServer(page(200, 0))
	slowHandshake.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		time.Sleep(pause)
		return &cert, nil
	}}
	slowHandshake.StartTLS()
	t.Cleanup(slowHandshake.Close)

	tests := []struct {
		name   string
		port   int
		health domain.Health
		slow   bool
	}{
		{"http", webServer(t, nil, page(200, pause)), domain.Degraded, true},
		{"https", webServer(t, &cert, page(200, pause)), domain.Degraded, true},
		{"slow error", webServer(t, nil, page(503, pause)), domain.Down, true},
		{"slow handshake", slowHandshake.Listener.Addr().(*net.TCPAddr).Port, domain.Healthy, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res, err := L7Tool{Roots: roots}.Run(context.Background(), Target{Host: "localhost", Port: tt.port})
			if err != nil {
				t.Fatal(err)
			}
			r := res.Data.(L7Result)
			if res.Health != tt.health || r.Slow != tt.slow || strings.Contains(res.Summary, "slow: the service took 2.") != tt.slow || r.ResponseMs < slowAnswerMs {
				t.Fatalf("got %s %q %+v", res.Health, res.Summary, r)
			}
		})
	}
	t.Run("ssh", func(t *testing.T) {
		t.Parallel()
		r, err := greet(context.Background(), Target{Host: "127.0.0.1", Port: serve(t, nil, func(c net.Conn) {
			time.Sleep(pause)
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n")
		})}, greetings[22])
		if res := r.result(); err != nil || res.Health != domain.Degraded {
			t.Fatalf("got %+v, %v", res, err)
		}
	})
}

func TestL7DoesNotReadThePage(t *testing.T) {
	port := webServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done() // a page that never ends
	})
	start := time.Now()
	res, err := L7Tool{}.Run(context.Background(), Target{Host: "localhost", Port: port})
	if err != nil || res.Health != domain.Healthy || time.Since(start) > 5*time.Second {
		t.Fatalf("got %+v, %v after %s", res, err, time.Since(start))
	}
}

// A port with an expected protocol does not pass with another one.
func TestL7ExpectedProtocol(t *testing.T) {
	port := webServer(t, nil, func(http.ResponseWriter, *http.Request) {})
	if r, err := (L7Tool{}).web(context.Background(), Target{Host: "localhost", Port: port}, "https"); err == nil {
		t.Fatalf("plain HTTP passed as HTTPS: %+v", r)
	}
}

// A printer listens on 9100-9107 and prints whatever it receives.
func TestL7SendsNothingToPrinters(t *testing.T) {
	var ln net.Listener
	for port := 9100; port <= 9107 && ln == nil; port++ {
		ln, _ = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	}
	if ln == nil {
		t.Skip("ports 9100-9107 are in use")
	}
	received := make(chan string, 10)
	port := serve(t, ln, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		received <- string(b)
	})
	if _, err := (L7Tool{}).Run(context.Background(), Target{Host: "127.0.0.1", Port: port}); !errors.Is(err, errUnrecognized) {
		t.Fatalf("err = %v", err)
	}
	if got := <-received; got != "" {
		t.Fatalf("sent %q", got)
	}
	select {
	case got := <-received:
		t.Fatalf("connected again and sent %q", got)
	case <-time.After(200 * time.Millisecond):
	}
}

// Shutdown must not wait for a service that says nothing.
func TestL7Canceled(t *testing.T) {
	port := serve(t, nil, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, err := (L7Tool{}).Run(ctx, Target{Host: "127.0.0.1", Port: port}); !errors.Is(err, context.Canceled) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}
