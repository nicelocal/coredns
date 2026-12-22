package cache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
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
		m.Answer = []dns.RR{test.A(fmt.Sprintf("example.org. 300 IN A 127.0.0.%d", ecs.Address[2]))}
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

// TestCacheECSOption checks that clients get their own ECS option back, with the
// scope of the answer, whether it is cached or not.
func TestCacheECSOption(t *testing.T) {
	type query struct {
		cidr string // empty for no ECS option.
		want int    // scope returned to the client.
	}
	for _, tc := range []struct {
		scope   int
		queries []query
	}{
		{24, []query{{"10.0.1.0/24", 24}, {"10.0.1.0/24", 24}, {"10.0.1.7/32", 24}}},
		{16, []query{{"10.0.1.0/24", 16}, {"10.0.2.0/24", 16}}},
		{24, []query{{"10.0.0.0/16", 24}, {"10.0.0.0/16", 24}}},
		{0, []query{{"10.0.1.0/24", 0}, {"2001:db8::/56", 0}, {"", 0}}},
		{noOption, []query{{"10.0.1.0/24", 0}, {"10.0.1.0/24", 0}}},
		{0, []query{{"0.0.0.0/0", 0}, {"0.0.0.0/0", 0}}},
		{0, []query{{"", 0}, {"", 0}}},
	} {
		c := New()
		c.Next = &ecsUpstream{scope: tc.scope}
		for i, q := range tc.queries {
			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			c.ServeDNS(context.TODO(), rec, ecsQueryNet(q.cidr))
			if rec.Msg == nil {
				t.Fatalf("scope %d, query %d: no response", tc.scope, i)
			}
			got := ecsOf(rec.Msg)
			if q.cidr == "" {
				if got != nil {
					t.Errorf("scope %d, query %d: unexpected ECS option %v", tc.scope, i, got)
				}
			} else if want := ecsOption(q.cidr, q.want); got == nil || got.String() != want.String() {
				t.Errorf("scope %d, query %d: got ECS option %v, want %v", tc.scope, i, got, want)
			}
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
		c.ServeDNS(context.TODO(), rec, ecsQueryNet(client))
		if u.calls != 1 || u.last.String() != "10.0.1.0/24/0" {
			t.Errorf("%s: got %d upstream calls, last with %v", client, u.calls, u.last)
		}
		if rec.Msg == nil {
			t.Fatal("no response")
		}
		if got := ecsOf(rec.Msg); got == nil || got.String() != client+"/24" {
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
			c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet("10.0.1.0/24"))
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
		ret, _ := c.ServeDNS(context.TODO(), rec, ecsQueryNet("10.0.1.0/24"))
		if stale {
			if rec.Msg == nil || rec.Msg.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
				t.Errorf("expected stale answer, got %v", rec.Msg)
			}
		} else if rec.Msg != nil || ret != dns.RcodeServerFailure {
			t.Errorf("expected SERVFAIL, got %d %v", ret, rec.Msg)
		}
	}
}

func TestCacheECSResponseMatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		query    string
		response *dns.EDNS0_SUBNET
		want     bool
	}{
		{"no option", "10.0.1.0/24", nil, true},
		{"match", "10.0.1.0/24", ecsOption("10.0.1.0/24", 24), true},
		{"other address", "10.0.1.0/24", ecsOption("10.0.2.0/24", 24), false},
		{"other source", "10.0.1.0/24", ecsOption("10.0.1.0/25", 24), false},
		{"other family", "10.0.1.0/24", ecsOption("2001:db8::/24", 24), false},
		{"unsolicited", "", ecsOption("10.0.1.0/24", 24), false},
		{"network chosen by the upstream", "0.0.0.0/0", ecsOption("192.0.2.0/24", 24), true},
	} {
		res := new(dns.Msg)
		if tc.response != nil {
			res.SetEdns0(4096, false)
			res.IsEdns0().Option = []dns.EDNS0{tc.response}
		}
		c := New()
		c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			res.SetReply(r)
			return dns.RcodeSuccess, w.WriteMsg(res)
		})
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		c.ServeDNS(context.TODO(), rec, ecsQueryNet(tc.query))
		if got := rec.Msg != nil; got != tc.want {
			t.Errorf("%s: accepted = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// TestCacheECSRefresh checks that background refreshes use the subnet of the
// query, and leave the entries of the other ones alone.
func TestCacheECSRefresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*Cache)
		after time.Duration
	}{
		{"prefetch", func(c *Cache) { c.prefetch = 1 }, 290 * time.Second},
		{"serve_stale immediate", func(c *Cache) { c.staleUpTo = time.Hour }, 310 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			tc.setup(c)
			var offset atomic.Int64
			base := time.Now()
			c.now = func() time.Time { return base.Add(time.Duration(offset.Load())) }

			var generation atomic.Int32
			generation.Store(1)
			queries := make(chan string, 10)
			c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
				ecs := *ecsOf(r)
				m := new(dns.Msg)
				m.SetReply(r)
				m.Answer = []dns.RR{test.A(fmt.Sprintf("example.org. 300 IN A 127.0.%d.%d", ecs.Address[2], generation.Load()))}
				sent := ecs.String()
				ecs.SourceScope = 24
				m.SetEdns0(4096, false)
				m.IsEdns0().Option = []dns.EDNS0{&ecs}
				err := w.WriteMsg(m)
				queries <- sent
				return dns.RcodeSuccess, err
			})
			query := func(cidr, want string) {
				t.Helper()
				rec := dnstest.NewRecorder(&test.ResponseWriter{})
				c.ServeDNS(context.TODO(), rec, ecsQueryNet(cidr))
				if got := rec.Msg.Answer[0].(*dns.A).A.String(); got != want {
					t.Errorf("%s: got %s, want %s", cidr, got, want)
				}
				if got := ecsOf(rec.Msg); got == nil || got.String() != cidr+"/24" {
					t.Errorf("%s: got ECS option %v", cidr, got)
				}
			}
			expect := func(want string) {
				t.Helper()
				select {
				case got := <-queries:
					if got != want {
						t.Errorf("upstream got ECS option %s, want %s", got, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("upstream was not queried")
				}
			}

			query("10.0.1.0/24", "127.0.1.1")
			expect("10.0.1.0/24/0")
			query("10.0.2.0/24", "127.0.2.1")
			expect("10.0.2.0/24/0")

			offset.Store(int64(tc.after))
			generation.Store(2)
			query("10.0.1.0/24", "127.0.1.1") // starts the refresh
			expect("10.0.1.0/24/0")
			query("10.0.1.0/24", "127.0.1.2")
			query("10.0.2.0/24", "127.0.2.1") // was not refreshed by the other one
			expect("10.0.2.0/24/0")
			if len(queries) != 0 {
				t.Errorf("unexpected upstream query %s", <-queries)
			}
		})
	}
}

// With serve_stale verify the client must get its ECS option in all cases.
func TestCacheECSVerifyStale(t *testing.T) {
	for _, timeout := range []time.Duration{0, 5 * time.Second} {
		for _, fail := range []bool{false, true} {
			t.Run(fmt.Sprintf("timeout=%s,fail=%t", timeout, fail), func(t *testing.T) {
				c, u := New(), &ecsUpstream{scope: 24}
				c.staleUpTo, c.verifyStale, c.verifyStaleTimeout = time.Hour, true, timeout
				now := time.Now()
				c.now = func() time.Time { return now }
				c.Next = u
				c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet("10.0.1.0/24"))

				now = now.Add(10 * time.Minute)
				want := "127.0.0.2"
				if fail {
					want = "127.0.0.1"
					c.Next = plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
						return dns.RcodeServerFailure, errors.New("upstream timeout")
					})
				}
				rec := dnstest.NewRecorder(&test.ResponseWriter{})
				c.ServeDNS(context.TODO(), rec, ecsQueryNet("10.0.1.0/24"))
				if rec.Msg == nil || len(rec.Msg.Answer) != 1 {
					t.Fatalf("unexpected response %v", rec.Msg)
				}
				if got := rec.Msg.Answer[0].(*dns.A).A.String(); got != want {
					t.Errorf("got %s, want %s", got, want)
				}
				if got := ecsOf(rec.Msg); got == nil || got.String() != "10.0.1.0/24/24" {
					t.Errorf("got ECS option %v", got)
				}
			})
		}
	}
}

// Only unexpired items count for the longest prefix match: an expired one for a
// network must not hide an answer valid for a larger one.
func TestCacheECSExpiredPrefix(t *testing.T) {
	for _, preferPositive := range []bool{false, true} {
		for _, staleUpTo := range []time.Duration{0, 24 * time.Hour} {
			for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
				c, u := New(), &ecsUpstream{scope: 24, rcode: rcode}
				c.staleUpTo, c.verifyStale, c.preferPositive = staleUpTo, true, preferPositive
				now := time.Now()
				c.now = func() time.Time { return now }
				c.Next = u
				for i := range 4 {
					c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet("10.0.1.0/24"))
					if i == 0 {
						now = now.Add(time.Hour)
						u.scope = 0
					}
				}
				if u.calls != 2 {
					t.Errorf("preferPositive=%t, staleUpTo=%s, %s: expected 2 upstream calls, got %d", preferPositive, staleUpTo, dns.RcodeToString[rcode], u.calls)
				}
			}
		}
	}
}

// A cached failure is only valid for one network, once expired it must not hide a denial for all of them.
func TestCacheECSExpiredFailure(t *testing.T) {
	c, u := New(), &ecsUpstream{scope: 0, rcode: dns.RcodeNameError}
	now := time.Now()
	c.now = func() time.Time { return now }
	c.Next = plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
		return dns.RcodeServerFailure, errors.New("upstream timeout")
	})
	c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet("10.0.1.0/24"))
	now = now.Add(time.Minute)
	c.Next = u
	for range 3 {
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet("10.0.1.0/24"))
	}
	if u.calls != 1 {
		t.Errorf("expected 1 upstream call, got %d", u.calls)
	}
}

// The longest prefix match applies to positive and negative answers together.
func TestCacheECSLongestPrefix(t *testing.T) {
	for _, tc := range []struct{ tailored, general int }{
		{dns.RcodeSuccess, dns.RcodeNameError},
		{dns.RcodeNameError, dns.RcodeSuccess},
	} {
		c, u := New(), &ecsUpstream{}
		c.Next = u
		for i, q := range []struct {
			cidr         string
			scope, rcode int
			want         int
		}{
			{"10.0.1.0/24", 24, tc.tailored, tc.tailored},
			{"10.0.2.0/24", 0, tc.general, tc.general},
			{"10.0.1.0/24", 0, dns.RcodeRefused, tc.tailored},
			{"10.0.3.0/24", 0, dns.RcodeRefused, tc.general},
		} {
			u.scope, u.rcode = q.scope, q.rcode
			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			c.ServeDNS(context.TODO(), rec, ecsQueryNet(q.cidr))
			if rec.Msg == nil || rec.Msg.Rcode != q.want {
				t.Errorf("tailored %s, query %d: got %v, want %s", dns.RcodeToString[tc.tailored], i, rec.Msg, dns.RcodeToString[q.want])
			}
		}
	}
}

// newTree returns a tree containing i for queries without ECS.
func newTree(i *item) *subnetTree {
	return (*subnetTree)(nil).insert([]*net.IPNet{&zeroSubnet}, i, time.Now(), 0)
}

// A single name must not use an unlimited amount of memory.
func TestCacheECSLimit(t *testing.T) {
	c, u := New(), &ecsUpstream{scope: 24}
	c.Next = u
	for i := range 3 * maxSubnets {
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet(cidr))
		calls := u.calls
		c.ServeDNS(context.TODO(), dnstest.NewRecorder(&test.ResponseWriter{}), ecsQueryNet(cidr))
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
