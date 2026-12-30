package diagnostics

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kmpoltorak/ai-network-incident-investigator/internal/domain"
)

const (
	maxHops = 30
	// A router needs about 3 s to find out that a neighbor is gone and say so.
	hopWait = 4 * time.Second
	silent  = "*"
)

type RouteResult struct {
	Target string `json:"target"`
	// Hops are the addresses that answered, in order; "*" is a silent one.
	Hops    []string `json:"hops"`
	Reached bool     `json:"reached"`
	// Refusal is what a router answered instead of passing the packet on.
	Refusal string `json:"refusal,omitempty"`
}

func (r RouteResult) result() Result {
	path := strings.Join(r.Hops, " → ")
	switch {
	case r.Reached:
		return Result{Health: domain.Healthy, Summary: fmt.Sprintf("path complete, hops: %d (%s)", len(r.Hops), path), Data: r}
	case r.Refusal != "":
		return Result{Health: domain.Down, Summary: fmt.Sprintf("path ends, %s (%s)", r.Refusal, path), Data: r}
	case len(r.Hops) == 0:
		return Result{Health: domain.Down, Summary: "no router on the path answered", Data: r}
	}
	return Result{Health: domain.Down, Summary: fmt.Sprintf("target not reached, last answer from hop %d (%s)", len(r.Hops), path), Data: r}
}

// RouteTool finds the routers on the way to the host: the system ping, once for
// every TTL and all at the same time. Unlike traceroute it needs no root.
type RouteTool struct{}

func (RouteTool) Name() string { return Route }

func (RouteTool) Run(ctx context.Context, t Target) (Result, error) {
	if err := t.Validate(); err != nil {
		return Result{}, err
	}
	// One lookup, so that every packet goes to the same address.
	addrs, err := net.DefaultResolver.LookupHost(ctx, t.Host)
	if err != nil {
		return Result{}, fmt.Errorf("route: %w", err)
	}
	ttlFlag := "-t"
	if runtime.GOOS == "darwin" {
		ttlFlag = "-m"
	}
	var wg sync.WaitGroup
	outs, errs := make([]string, maxHops), make([]error, maxHops)
	for i := range maxHops {
		wg.Go(func() {
			outs[i], errs[i] = ping(ctx, hopWait, "-n", "-c", "1", ttlFlag, strconv.Itoa(i+1), "--", addrs[0])
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return Result{}, fmt.Errorf("route: %w", err)
		}
		if _, err := parsePing(outs[i]); err != nil {
			return Result{}, fmt.Errorf("route: %w: %s", err, truncate(strings.TrimSpace(outs[i]), 200))
		}
	}
	return parseRoute(addrs[0], outs).result(), nil
}

var (
	// "64 bytes from 192.0.2.1: icmp_seq=1 ttl=57 time=9.1 ms"
	echoReply = regexp.MustCompile(`(?m)^\d+ bytes from .* time[=<]`)
	// Linux: "From 192.0.2.1 icmp_seq=1 Time to live exceeded"
	// macOS: "36 bytes from 192.0.2.1: Time to live exceeded"
	// IPv6:  "From 2001:db8::1 icmp_seq=1 Time exceeded: Hop limit"
	routerReply = regexp.MustCompile(`(?m)^(?:From|\d+ bytes from) ([0-9a-fA-F.:]*[0-9a-fA-F])\S* (?:icmp_seq=\d+ )?(.+?)\r?$`)
)

// parseRoute reads the outputs of ping for TTL 1, 2, 3...
func parseRoute(target string, outs []string) RouteResult {
	r := RouteResult{Target: target, Hops: []string{}}
	add := func(ttl int, addr string) {
		for len(r.Hops) < ttl-1 {
			r.Hops = append(r.Hops, silent)
		}
		r.Hops = append(r.Hops, addr)
	}
	for i, out := range outs {
		if echoReply.MatchString(out) {
			add(i+1, target)
			r.Reached = true
			return r
		}
		m := routerReply.FindStringSubmatch(out)
		switch {
		case m == nil:
		case strings.HasPrefix(m[2], "Time "):
			add(i+1, m[1])
		case r.Refusal == "":
			// Sent for every packet that gets that far, so the TTL says nothing.
			r.Refusal = fmt.Sprintf("%s answers %q", m[1], m[2])
			if !slices.Contains(r.Hops, m[1]) {
				add(i+1, m[1])
			}
		}
	}
	return r
}
