package cache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

func ecsOption(cidr string, scope int) *dns.EDNS0_SUBNET {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	ones, bits := network.Mask.Size()
	ecs := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: uint8(ones), SourceScope: uint8(scope), Address: ip}
	if bits == 128 {
		ecs.Family = 2
	}
	return ecs
}

// ecsQuery returns a query with an ECS option, or without EDNS if cidr is empty.
func ecsQuery(cidr string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	if cidr != "" {
		m.SetEdns0(4096, false)
		m.IsEdns0().Option = []dns.EDNS0{ecsOption(cidr, 0)}
	}
	return m
}

const noOption = -1 // the upstream does not return an ECS option.

// ecsUpstream answers with the given scope, and counts queries.
type ecsUpstream struct {
	scope int
	rcode int
	calls int
	last  *dns.EDNS0_SUBNET
}

func (u *ecsUpstream) Name() string { return "upstream" }

func (u *ecsUpstream) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	u.calls++
	u.last = nil
	m := new(dns.Msg)
	m.SetRcode(r, u.rcode)
	if u.rcode == dns.RcodeSuccess {
		m.Answer = []dns.RR{test.A(fmt.Sprintf("example.org. 300 IN A 127.0.0.%d", 1+(u.calls-1)%250))}
	} else {
		m.Ns = []dns.RR{test.SOA("example.org. 300 IN SOA ns.example.org. h.example.org. 1 7200 3600 1209600 300")}
	}
	if ecs := subnetOption(r); ecs != nil {
		sent := *ecs
		u.last = &sent
		if u.scope != noOption {
			reply := *ecs
			reply.SourceScope = uint8(u.scope)
			m.SetEdns0(4096, false)
			m.IsEdns0().Option = []dns.EDNS0{&reply}
		}
	}
	return dns.RcodeSuccess, w.WriteMsg(m)
}

func TestCacheECS(t *testing.T) {
	type query struct {
		cidr  string // empty for no ECS option.
		scope int    // scope returned by the upstream, if queried.
		hit   bool
		want  int // scope returned to the client.
	}
	tests := []struct {
		name    string
		queries []query
	}{
		{"scope equal to source", []query{
			{"10.0.1.0/24", 24, false, 24}, {"10.0.1.0/24", 24, true, 24},
			{"10.0.1.7/32", 32, true, 24}, // covered
			{"10.0.2.0/24", 24, false, 24}, {"10.0.2.0/24", 24, true, 24},
			{"10.0.0.0/16", 16, false, 16}, // not covered
		}},
		{"scope 0 is valid for all networks", []query{
			{"10.0.1.0/24", 0, false, 0}, {"10.0.1.0/24", 0, true, 0}, {"192.0.2.0/24", 0, true, 0},
			{"2001:db8::/56", 0, true, 0}, {"0.0.0.0/0", 0, true, 0}, {"", 0, true, 0},
		}},
		{"scope 0 for an IPv6 query", []query{
			{"2001:db8::/56", 0, false, 0}, {"2001:db8:1::/56", 0, true, 0}, {"10.0.1.0/24", 0, true, 0},
		}},
		{"no option is equivalent to scope 0", []query{
			{"10.0.1.0/24", noOption, false, 0}, {"10.0.1.0/24", 0, true, 0}, {"10.0.2.0/24", 0, true, 0}, {"2001:db8::/56", 0, true, 0},
		}},
		{"scope shorter than source", []query{
			{"10.0.1.0/24", 16, false, 16}, {"10.0.2.0/24", 16, true, 16}, {"10.1.0.0/24", 16, false, 16},
		}},
		{"scope longer than source is an exact match", []query{
			{"10.0.0.0/16", 24, false, 24}, {"10.0.0.0/16", 24, true, 24}, {"10.0.0.0/24", 24, false, 24},
			{"10.0.0.0/16", 24, true, 24},
		}},
		{"scope longer than the maximum source", []query{
			{"2001:db8::1/128", 128, false, 128}, {"2001:db8::1/128", 128, true, 128}, {"2001:db8::2/128", 128, false, 128},
		}},
		{"source 0 is only valid for source 0", []query{
			{"0.0.0.0/0", 0, false, 0}, {"0.0.0.0/0", 0, true, 0}, {"10.0.1.0/24", 24, false, 24}, {"", 0, false, 0},
		}},
		{"no ECS is only valid for no ECS", []query{
			{"", 0, false, 0}, {"", 0, true, 0}, {"10.0.1.0/24", 24, false, 24}, {"2001:db8::/56", 56, false, 56}, {"0.0.0.0/0", 0, false, 0},
		}},
	}
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		for _, tc := range tests {
			t.Run(tc.name+"/"+dns.RcodeToString[rcode], func(t *testing.T) {
				c, u := New(), &ecsUpstream{rcode: rcode}
				c.Next = u
				for i, q := range tc.queries {
					u.scope = q.scope
					before := u.calls
					rec := dnstest.NewRecorder(&test.ResponseWriter{})
					c.ServeDNS(context.TODO(), rec, ecsQuery(q.cidr))
					if rec.Msg == nil || rec.Msg.Rcode != rcode {
						t.Fatalf("query %d (%s): unexpected response %v", i, q.cidr, rec.Msg)
					}
					if hit := u.calls == before; hit != q.hit {
						t.Errorf("query %d (%s): hit = %t, want %t", i, q.cidr, hit, q.hit)
					}
					got := subnetOption(rec.Msg)
					if q.cidr == "" {
						if got != nil {
							t.Errorf("query %d: unexpected ECS option %v", i, got)
						}
						continue
					}
					if want := ecsOption(q.cidr, q.want); got == nil || got.String() != want.String() {
						t.Errorf("query %d: got ECS option %v, want %v", i, got, want)
					}
				}
			})
		}
	}
}

// The prefix sent to the upstream is limited, the client gets its own back.
func TestCacheECSMaximumPrefix(t *testing.T) {
	c, u := New(), &ecsUpstream{scope: 24}
	c.mask_v4_size = 24
	c.Next = u
	for _, client := range []string{"10.0.1.7/32", "10.0.1.8/32"} {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		c.ServeDNS(context.TODO(), rec, ecsQuery(client))
		if u.calls != 1 || u.last.String() != "10.0.1.0/24/0" {
			t.Errorf("%s: got %d upstream calls, last with %v", client, u.calls, u.last)
		}
		if rec.Msg == nil {
			t.Fatal("no response")
		}
		if got := subnetOption(rec.Msg); got == nil || got.String() != client+"/24" {
			t.Errorf("%s: got ECS option %v", client, got)
		}
	}
}

// Mismatched responses are dropped, and the client gets a failure.
func TestCacheECSMismatch(t *testing.T) {
	for _, stale := range []bool{false, true} {
		c, u := New(), &ecsUpstream{scope: 24}
		now := time.Now()
		c.now = func() time.Time { return now }
		c.Next = u
		if stale {
			c.staleUpTo, c.verifyStale = time.Hour, true
			c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQuery("10.0.1.0/24"))
			now = now.Add(10 * time.Minute)
		}
		c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{test.A("example.org. 300 IN A 192.0.2.66")}
			m.SetEdns0(4096, false)
			m.IsEdns0().Option = []dns.EDNS0{ecsOption("10.0.9.0/24", 24)}
			return dns.RcodeSuccess, w.WriteMsg(m)
		})
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		ret, _ := c.ServeDNS(context.TODO(), rec, ecsQuery("10.0.1.0/24"))
		if stale {
			if rec.Msg == nil || rec.Msg.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
				t.Errorf("expected stale answer, got %v", rec.Msg)
			}
		} else if rec.Msg != nil || ret != dns.RcodeServerFailure {
			t.Errorf("expected SERVFAIL, got %d %v", ret, rec.Msg)
		}
	}
}

// A failure of the next plugin is cached only for the subnet that triggered it.
func TestCacheECSServerFailure(t *testing.T) {
	calls := 0
	c := New()
	c.Next = plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
		calls++
		return dns.RcodeServerFailure, errors.New("upstream timeout")
	})
	for i, tc := range []struct {
		cidr  string
		calls int
	}{{"10.0.1.0/24", 1}, {"10.0.1.0/24", 1}, {"10.0.2.0/24", 2}} {
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQuery(tc.cidr))
		if calls != tc.calls {
			t.Errorf("query %d: expected %d upstream calls, got %d", i, tc.calls, calls)
		}
	}
}

// A single name must not use an unlimited amount of memory.
func TestCacheECSLimit(t *testing.T) {
	c, u := New(), &ecsUpstream{scope: 24}
	c.Next = u
	for i := range 3 * maxSubnets {
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQuery(cidr))
		calls := u.calls
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQuery(cidr))
		if u.calls != calls {
			t.Fatalf("%s was not cached", cidr)
		}
	}
	k := noClientSubnet.keys("example.org.", dns.TypeA, dns.ClassINET, false, false)[0]
	tree, _ := c.pcache.Get(k)
	stored := 0
	for range tree.tree.Enumerate() {
		stored++
	}
	if stored > maxSubnets {
		t.Errorf("%d networks stored, want at most %d", stored, maxSubnets)
	}
}
