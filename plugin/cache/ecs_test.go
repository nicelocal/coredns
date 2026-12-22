package cache

import (
	"context"
	"errors"
	"net"
	"testing"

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
