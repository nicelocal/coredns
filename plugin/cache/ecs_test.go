package cache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

func ecsQuery(ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	m.SetEdns0(4096, false)
	o := m.IsEdns0()
	o.Option = append(o.Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP(ip).To4(),
	})
	return m
}

// TestCacheECSScopeEqualsSource checks that an answer whose SCOPE PREFIX-LENGTH
// equals the query's SOURCE PREFIX-LENGTH is a hit for that network only.
func TestCacheECSScopeEqualsSource(t *testing.T) {
	calls := 0
	c := New()
	c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		calls++
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{test.A("example.org. 300 IN A 127.0.0.1")}
		ecs := *r.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
		ecs.SourceScope = ecs.SourceNetmask
		m.SetEdns0(4096, false)
		m.IsEdns0().Option = []dns.EDNS0{&ecs}
		return dns.RcodeSuccess, w.WriteMsg(m)
	})

	for i, tc := range []struct {
		ip    string
		calls int
	}{
		{"10.0.1.0", 1},
		{"10.0.1.0", 1},
		{"10.0.2.0", 2},
		{"10.0.2.0", 2},
		{"10.0.1.0", 2},
	} {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		c.ServeDNS(context.TODO(), rec, ecsQuery(tc.ip))
		if rec.Msg == nil || len(rec.Msg.Answer) != 1 {
			t.Fatalf("query %d: expected one answer, got %v", i, rec.Msg)
		}
		if calls != tc.calls {
			t.Errorf("query %d (%s): expected %d upstream calls, got %d", i, tc.ip, tc.calls, calls)
		}
	}
}

// TestCacheECSServerFailure checks that a failure of the next plugin is cached
// for the client subnet that triggered it, and only for it.
func TestCacheECSServerFailure(t *testing.T) {
	calls := 0
	c := New()
	c.Next = plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
		calls++
		return dns.RcodeServerFailure, errors.New("upstream timeout")
	})

	for i, tc := range []struct {
		ip    string
		calls int
	}{
		{"10.0.1.0", 1},
		{"10.0.1.0", 1},
		{"10.0.2.0", 2},
	} {
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQuery(tc.ip))
		if calls != tc.calls {
			t.Errorf("query %d (%s): expected %d upstream calls, got %d", i, tc.ip, tc.calls, calls)
		}
	}
}

// TestCacheECSScopeZero checks that answers with a SCOPE PREFIX-LENGTH of 0, or
// without an ECS option, are cached for IPv4 and IPv6 queries.
func TestCacheECSScopeZero(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		for _, option := range []bool{false, true} {
			for _, ecs := range []dns.EDNS0_SUBNET{
				{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("10.0.1.0").To4()},
				{Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: 56, Address: net.ParseIP("2001:db8::")},
			} {
				calls := 0
				c := New()
				c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
					calls++
					m := new(dns.Msg)
					m.SetRcode(r, rcode)
					if rcode == dns.RcodeSuccess {
						m.Answer = []dns.RR{test.A("example.org. 300 IN A 127.0.0.1")}
					} else {
						m.Ns = []dns.RR{test.SOA("example.org. 300 IN SOA ns.example.org. h.example.org. 1 7200 3600 1209600 300")}
					}
					if option {
						m.SetEdns0(4096, false)
						m.IsEdns0().Option = []dns.EDNS0{&ecs}
					}
					return dns.RcodeSuccess, w.WriteMsg(m)
				})
				for range 3 {
					m := ecsQuery("10.0.1.0")
					sent := ecs
					m.IsEdns0().Option = []dns.EDNS0{&sent}
					rec := dnstest.NewRecorder(&test.ResponseWriter{})
					c.ServeDNS(context.TODO(), rec, m)
					if rec.Msg == nil || rec.Msg.Rcode != rcode {
						t.Fatalf("unexpected response %v", rec.Msg)
					}
				}
				if calls != 1 {
					t.Errorf("%s, %s, option %t: expected 1 upstream call, got %d", ecs.String(), dns.RcodeToString[rcode], option, calls)
				}
			}
		}
	}
}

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

// ecsOf returns the ECS option of m, or nil if there is none.
func ecsOf(m *dns.Msg) *dns.EDNS0_SUBNET {
	if o := m.IsEdns0(); o != nil {
		for _, option := range o.Option {
			if ecs, ok := option.(*dns.EDNS0_SUBNET); ok {
				return ecs
			}
		}
	}
	return nil
}

// ecsQuery returns a query with an ECS option, or without EDNS if cidr is empty.
func ecsQueryNet(cidr string) *dns.Msg {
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
	if ecs := ecsOf(r); ecs != nil {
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

// TestCacheECSSharing checks what queries can use a cached answer.
func TestCacheECSSharing(t *testing.T) {
	type query struct {
		cidr  string // empty for no ECS option.
		scope int    // scope returned by the upstream, if queried.
		hit   bool
	}
	tests := []struct {
		name    string
		queries []query
	}{
		{"scope equal to source", []query{
			{"10.0.1.0/24", 24, false}, {"10.0.1.0/24", 24, true},
			{"10.0.1.7/32", 32, true}, // covered
			{"10.0.2.0/24", 24, false}, {"10.0.2.0/24", 24, true},
			{"10.0.0.0/16", 16, false}, // not covered
		}},
		{"scope 0 is valid for all networks", []query{
			{"10.0.1.0/24", 0, false}, {"10.0.1.0/24", 0, true}, {"192.0.2.0/24", 0, true},
			{"2001:db8::/56", 0, true}, {"0.0.0.0/0", 0, true}, {"", 0, true},
		}},
		{"scope 0 for an IPv6 query", []query{
			{"2001:db8::/56", 0, false}, {"2001:db8:1::/56", 0, true}, {"10.0.1.0/24", 0, true},
		}},
		{"no option is equivalent to scope 0", []query{
			{"10.0.1.0/24", noOption, false}, {"10.0.1.0/24", 0, true}, {"10.0.2.0/24", 0, true}, {"2001:db8::/56", 0, true},
		}},
		{"scope shorter than source", []query{
			{"10.0.1.0/24", 16, false}, {"10.0.2.0/24", 16, true}, {"10.1.0.0/24", 16, false},
		}},
		{"scope longer than source is an exact match", []query{
			{"10.0.0.0/16", 24, false}, {"10.0.0.0/16", 24, true}, {"10.0.0.0/24", 24, false},
			{"10.0.0.0/16", 24, true},
		}},
		{"scope longer than the maximum source", []query{
			{"2001:db8::1/128", 128, false}, {"2001:db8::1/128", 128, true}, {"2001:db8::2/128", 128, false},
		}},
		{"source 0 is only valid for source 0", []query{
			{"0.0.0.0/0", 0, false}, {"0.0.0.0/0", 0, true}, {"10.0.1.0/24", 24, false}, {"", 0, false},
		}},
		{"no ECS is only valid for no ECS", []query{
			{"", 0, false}, {"", 0, true}, {"10.0.1.0/24", 24, false}, {"2001:db8::/56", 56, false}, {"0.0.0.0/0", 0, false},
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
					c.ServeDNS(context.TODO(), rec, ecsQueryNet(q.cidr))
					if rec.Msg == nil || rec.Msg.Rcode != rcode {
						t.Fatalf("query %d (%s): unexpected response %v", i, q.cidr, rec.Msg)
					}
					if hit := u.calls == before; hit != q.hit {
						t.Errorf("query %d (%s): hit = %t, want %t", i, q.cidr, hit, q.hit)
					}
				}
			})
		}
	}
}

// A stale denial for all networks must not hide a newer answer for one of them.
func TestCacheECSStaleDenial(t *testing.T) {
	for _, preferPositive := range []bool{false, true} {
		c, u := New(), &ecsUpstream{scope: 0, rcode: dns.RcodeNameError}
		c.staleUpTo, c.verifyStale, c.preferPositive = 24*time.Hour, true, preferPositive
		now := time.Now()
		c.now = func() time.Time { return now }
		c.Next = u
		query := func(want, calls int) {
			t.Helper()
			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			c.ServeDNS(context.TODO(), rec, ecsQueryNet("10.0.1.0/24"))
			if rec.Msg == nil || rec.Msg.Rcode != want || u.calls != calls {
				t.Errorf("preferPositive=%t: got %v after %d calls, want %s after %d", preferPositive, rec.Msg, u.calls, dns.RcodeToString[want], calls)
			}
		}
		query(dns.RcodeNameError, 1)
		now = now.Add(time.Hour)
		u.scope, u.rcode = 24, dns.RcodeSuccess
		query(dns.RcodeSuccess, 2)
		query(dns.RcodeSuccess, 2)
	}
}

// A cached failure must not hide a stale answer valid only for the same prefix.
func TestCacheECSFailureExactMatch(t *testing.T) {
	c, u := New(), &ecsUpstream{scope: 24}
	c.staleUpTo, c.verifyStale = time.Hour, true
	now := time.Now()
	c.now = func() time.Time { return now }
	c.Next = u
	for i := range 3 {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		c.ServeDNS(context.TODO(), rec, ecsQueryNet("10.0.0.0/16"))
		if rec.Msg == nil || rec.Msg.Rcode != dns.RcodeSuccess {
			t.Fatalf("query %d: expected the stale answer, got %v", i, rec.Msg)
		}
		now = now.Add(10 * time.Minute)
		c.Next = plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
			return dns.RcodeServerFailure, errors.New("upstream timeout")
		})
	}
}

// The last known good answer of a network must not be served to other ones.
func TestCacheECSLastKnownGood(t *testing.T) {
	c := New()
	c.staleUpTo, c.verifyStale, c.preferPositive = time.Hour, true, true
	now := time.Now()
	c.now = func() time.Time { return now }
	answer := func(scope uint8, answers ...dns.RR) plugin.Handler {
		return plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = answers
			ecs := *ecsOf(r)
			ecs.SourceScope = scope
			m.SetEdns0(4096, false)
			m.IsEdns0().Option = []dns.EDNS0{&ecs}
			return dns.RcodeSuccess, w.WriteMsg(m)
		})
	}
	query := func(cidr string) *dns.Msg {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		c.ServeDNS(context.TODO(), rec, ecsQueryNet(cidr))
		return rec.Msg
	}

	c.Next = answer(24, test.A("example.org. 300 IN A 127.0.0.1"))
	query("10.0.1.0/24")
	now = now.Add(10 * time.Minute)
	c.Next = answer(0)
	for _, cidr := range []string{"10.0.1.0/24", "10.0.1.0/24"} {
		if m := query(cidr); m == nil || len(m.Answer) != 1 {
			t.Errorf("%s: expected the last known good answer, got %v", cidr, m)
		}
	}
	if m := query("10.0.2.0/24"); m == nil || len(m.Answer) != 0 {
		t.Errorf("got the answer of another subnet: %v", m)
	}
}

// Meant to be run with the race detector.
func TestCacheECSConcurrent(t *testing.T) {
	c := New()
	c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		ecs := *ecsOf(r)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{test.A(fmt.Sprintf("example.org. 300 IN A 127.0.0.%d", ecs.Address.To4()[2]))}
		ecs.SourceScope = 24
		m.SetEdns0(4096, false)
		m.IsEdns0().Option = []dns.EDNS0{&ecs}
		return dns.RcodeSuccess, w.WriteMsg(m)
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 500 {
				subnet := i % 50
				rec := dnstest.NewRecorder(&test.ResponseWriter{})
				c.ServeDNS(context.TODO(), rec, ecsQueryNet(fmt.Sprintf("10.0.%d.0/24", subnet)))
				if got, want := rec.Msg.Answer[0].(*dns.A).A.String(), fmt.Sprintf("127.0.0.%d", subnet); got != want {
					t.Errorf("got the answer %s of another subnet, want %s", got, want)
				}
			}
		})
	}
	wg.Wait()
}
