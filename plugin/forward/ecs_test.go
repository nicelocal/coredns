package forward

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/pkg/proxy"
	"github.com/coredns/coredns/plugin/pkg/transport"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

func hasSubnet(m *dns.Msg) bool {
	if o := m.IsEdns0(); o != nil {
		for _, option := range o.Option {
			if option.Option() == dns.EDNS0SUBNET {
				return true
			}
		}
	}
	return false
}

// A refused query with an ECS option is retried without it (RFC 7871 section 7.3).
func TestForwardRefusedSubnet(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ecs       bool
		refuseAll bool
		rcode     int
		queries   int32
	}{
		{"ECS refused", true, false, dns.RcodeSuccess, 2},
		{"always refused", true, true, dns.RcodeRefused, 2},
		{"refused without ECS", false, true, dns.RcodeRefused, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			s := dnstest.NewServer(func(w dns.ResponseWriter, r *dns.Msg) {
				queries.Add(1)
				m := new(dns.Msg)
				m.SetReply(r)
				if tc.refuseAll || hasSubnet(r) {
					m.Rcode = dns.RcodeRefused
				} else {
					m.Answer = append(m.Answer, test.A("example.org. IN A 127.0.0.1"))
					if cookie, ok := r.IsEdns0().Option[0].(*dns.EDNS0_COOKIE); !ok || cookie.Cookie != "0102030405060708" {
						t.Errorf("other options were not preserved: %v", r.IsEdns0())
					}
				}
				w.WriteMsg(m)
			})
			defer s.Close()

			f := New()
			f.SetProxy(proxy.NewProxy("TestForwardRefusedSubnet", s.Addr, transport.DNS))
			defer f.OnShutdown()

			req := new(dns.Msg)
			req.SetQuestion("example.org.", dns.TypeA)
			req.SetEdns0(4096, false)
			if tc.ecs {
				req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(10, 0, 1, 0).To4(),
				})
			}
			req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})

			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			if _, err := f.ServeDNS(context.TODO(), rec, req); err != nil {
				t.Fatal(err)
			}
			if rec.Msg.Rcode != tc.rcode || queries.Load() != tc.queries {
				t.Errorf("got %s after %d queries, want %s after %d", dns.RcodeToString[rec.Msg.Rcode], queries.Load(), dns.RcodeToString[tc.rcode], tc.queries)
			}
		})
	}
}
