package diagnostics

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

func TestParseRoute(t *testing.T) {
	const (
		linuxHop1  = "From 192.0.2.1 icmp_seq=1 Time to live exceeded\n"
		linuxHop3  = "From 198.51.100.9 icmp_seq=1 Time to live exceeded\n"
		linuxReply = "PING 203.0.113.7 (203.0.113.7) 56(84) bytes of data.\n64 bytes from 203.0.113.7: icmp_seq=1 ttl=57 time=9.12 ms\n"
		nothing    = "1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"
	)
	tests := []struct {
		name    string
		outs    []string
		hops    []string
		health  domain.Health
		summary string
	}{
		{"linux", []string{linuxHop1, nothing, linuxHop3, linuxReply, linuxReply},
			[]string{"192.0.2.1", "*", "198.51.100.9", "203.0.113.7"}, domain.Healthy, "path complete, hops: 4 (192.0.2.1 → * → 198.51.100.9 → 203.0.113.7)"},
		{"macos", []string{"92 bytes from 192.0.2.1: Time to live exceeded\nVr HL TOS\n", "64 bytes from 203.0.113.7: icmp_seq=0 ttl=50 time=17.397 ms\n"},
			[]string{"192.0.2.1", "203.0.113.7"}, domain.Healthy, "hops: 2"},
		{"ipv6", []string{"From fe80::1%eth0 icmp_seq=1 Time exceeded: Hop limit\n", nothing},
			[]string{"fe80::1"}, domain.Down, "last answer from hop 1 (fe80::1)"},
		{"stops", []string{linuxHop1, nothing, linuxHop3, nothing, nothing},
			[]string{"192.0.2.1", "*", "198.51.100.9"}, domain.Down, "target not reached, last answer from hop 3"},
		// The router that answers for a missing host is already on the list.
		{"no such host", []string{linuxHop1, "From 192.0.2.1 icmp_seq=1 Destination Host Unreachable\n", nothing},
			[]string{"192.0.2.1"}, domain.Down, `path ends, 192.0.2.1 answers "Destination Host Unreachable" (192.0.2.1)`},
		{"refused further on", []string{linuxHop1, "From 198.51.100.9 icmp_seq=1 Packet filtered\n"},
			[]string{"192.0.2.1", "198.51.100.9"}, domain.Down, `198.51.100.9 answers "Packet filtered"`},
		{"silence", []string{nothing, nothing}, []string{}, domain.Down, "no router on the path answered"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := parseRoute("203.0.113.7", tt.outs)
			res := r.result()
			if !slices.Equal(r.Hops, tt.hops) || res.Health != tt.health || !strings.Contains(res.Summary, tt.summary) {
				t.Fatalf("got %+v, %s %q", r, res.Health, res.Summary)
			}
		})
	}
}

// Every hop needs its own TTL, and an address that is looked up only once.
func TestRouteTool(t *testing.T) {
	fakePing(t, `
while [ $# -gt 1 ]; do case "$1" in -t|-m) ttl=$2; esac; shift; done
case $ttl in
1) echo "From 192.0.2.1 icmp_seq=1 Time to live exceeded" ;;
2) ;;
*) echo "64 bytes from $1: icmp_seq=1 ttl=57 time=9.12 ms" ;;
esac
echo "1 packets transmitted, 0 received, 100% packet loss, time 0ms"
`)
	res, err := RouteTool{}.Run(context.Background(), Target{Host: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.1", "*", "192.0.2.7"}; res.Health != domain.Healthy || !slices.Equal(res.Data.(RouteResult).Hops, want) {
		t.Fatalf("got %+v, want hops %v", res, want)
	}
}

// A ping that cannot run says nothing about the path.
func TestRouteToolWithoutPing(t *testing.T) {
	fakePing(t, `echo "ping: socket: Operation not permitted"; exit 2`)
	if res, err := (RouteTool{}).Run(context.Background(), Target{Host: "192.0.2.7"}); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("got %+v, %v", res, err)
	}
}

func TestRouteToolLoopback(t *testing.T) {
	if _, err := exec.LookPath("ping"); err != nil {
		t.Skip("ping binary not available")
	}
	res, err := RouteTool{}.Run(context.Background(), Target{Host: "127.0.0.1"})
	if err != nil {
		t.Skipf("ping not permitted in this environment: %v", err)
	}
	if hops := res.Data.(RouteResult).Hops; res.Health != domain.Healthy || !slices.Equal(hops, []string{"127.0.0.1"}) {
		t.Fatalf("got %+v", res)
	}
}
