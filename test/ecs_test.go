package test

import (
	"net"
	"sync"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

func subnetOption(m *dns.Msg) *dns.EDNS0_SUBNET {
	if o := m.IsEdns0(); o != nil {
		for _, option := range o.Option {
			if ecs, ok := option.(*dns.EDNS0_SUBNET); ok {
				return ecs
			}
		}
	}
	return nil
}

// TestECSCache sends queries through a server with the ecs_remap, cache and
// forward plugins, and checks which ones reach the upstream.
func TestECSCache(t *testing.T) {
	const (
		plain = iota // no OPT record
		edns
		ecs
	)
	for _, tc := range []struct {
		name  string
		remap string
		scope int // returned by the upstream, -1 for no ECS option.
		want  []string
	}{
		{"remap, scope 24", "ecs_remap {\n127.0.0.1 198.51.100.0/24\n}", 24, []string{"198.51.100.0/24/0"}},
		{"remap, scope 0", "ecs_remap {\n127.0.0.1 198.51.100.0/24\n}", 0, []string{"198.51.100.0/24/0"}},
		{"remap, no option", "ecs_remap {\n127.0.0.1 198.51.100.0/24\n}", -1, []string{"198.51.100.0/24/0"}},
		// Queries with and without the option are cached separately.
		{"no remap", "", 24, []string{"", "192.0.2.0/25/0"}},
	} {
		for _, qname := range []string{"example.org.", "nx.example.org."} {
			t.Run(tc.name+"/"+qname, func(t *testing.T) {
				var mu sync.Mutex
				var got []string
				s := dnstest.NewServer(func(w dns.ResponseWriter, r *dns.Msg) {
					if r.Question[0].Name != qname {
						return
					}
					m := new(dns.Msg)
					m.SetReply(r)
					if qname == "nx.example.org." {
						m.Rcode = dns.RcodeNameError
						m.Ns = []dns.RR{test.SOA("example.org. 300 IN SOA ns.example.org. h.example.org. 1 7200 3600 1209600 300")}
					} else {
						m.Answer = []dns.RR{test.A("example.org. 300 IN A 127.0.0.1")}
					}
					sent := ""
					if option := subnetOption(r); option != nil {
						sent = option.String()
						if tc.scope >= 0 {
							reply := *option
							reply.SourceScope = uint8(tc.scope)
							m.SetEdns0(4096, false)
							m.IsEdns0().Option = []dns.EDNS0{&reply}
						}
					}
					mu.Lock()
					got = append(got, sent)
					mu.Unlock()
					w.WriteMsg(m)
				})
				defer s.Close()

				i, udp, _, err := CoreDNSServerAndPorts(".:0 {\nbind 127.0.0.1\n" + tc.remap + "\ncache\nforward . " + s.Addr + "\n}")
				if err != nil {
					t.Fatalf("Could not get CoreDNS serving instance: %s", err)
				}
				defer i.Stop()

				for _, mode := range []int{plain, edns, ecs, plain, edns, ecs} {
					q := new(dns.Msg)
					q.SetQuestion(qname, dns.TypeA)
					if mode != plain {
						q.SetEdns0(1232, false)
					}
					if mode == ecs {
						q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
							Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 25, Address: net.IPv4(192, 0, 2, 0).To4(),
						}}
					}
					r, err := dns.Exchange(q, udp)
					if err != nil {
						t.Fatal(err)
					}
					if (r.IsEdns0() != nil) != (mode != plain) {
						t.Errorf("mode %d: got OPT record %v", mode, r.IsEdns0())
					}
					option := subnetOption(r)
					if (option != nil) != (mode == ecs) {
						t.Errorf("mode %d: got ECS option %v", mode, option)
					}
					if option != nil && (option.SourceNetmask != 25 || !option.Address.Equal(net.IPv4(192, 0, 2, 0))) {
						t.Errorf("ECS option %v does not match the query", option)
					}
				}

				mu.Lock()
				defer mu.Unlock()
				if len(got) != len(tc.want) {
					t.Fatalf("upstream got queries with ECS options %q, want %q", got, tc.want)
				}
				for k := range got {
					if got[k] != tc.want[k] {
						t.Errorf("upstream got queries with ECS options %q, want %q", got, tc.want)
					}
				}
			})
		}
	}
}

// TestECSCacheRefused checks that the answer to a query retried without ECS, because
// the upstream refused the network of the client, is not used for other networks.
func TestECSCacheRefused(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeServerFailure} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			var mu sync.Mutex
			queries := 0
			s := dnstest.NewServer(func(w dns.ResponseWriter, r *dns.Msg) {
				if r.Question[0].Name != "example.org." {
					return
				}
				mu.Lock()
				queries++
				mu.Unlock()
				m := new(dns.Msg)
				m.SetReply(r)
				option := subnetOption(r)
				switch {
				case option == nil: // the retry
					m.Rcode = rcode
					if rcode == dns.RcodeSuccess {
						m.Answer = []dns.RR{test.A("example.org. 300 IN A 192.0.2.55")}
					} else {
						m.Ns = []dns.RR{test.SOA("example.org. 300 IN SOA ns.example.org. h.example.org. 1 7200 3600 1209600 300")}
					}
				case option.Address.Equal(net.IPv4(198, 51, 100, 0)):
					m.Rcode = dns.RcodeRefused
				default:
					m.Answer = []dns.RR{test.A("example.org. 300 IN A 192.0.2.22")}
				}
				if option != nil {
					reply := *option
					reply.SourceScope = reply.SourceNetmask
					m.SetEdns0(4096, false)
					m.IsEdns0().Option = []dns.EDNS0{&reply}
				}
				w.WriteMsg(m)
			})
			defer s.Close()

			i, udp, _, err := CoreDNSServerAndPorts(".:0 {\nbind 127.0.0.1\ncache\nforward . " + s.Addr + "\n}")
			if err != nil {
				t.Fatalf("Could not get CoreDNS serving instance: %s", err)
			}
			defer i.Stop()

			refused, accepted := net.IPv4(198, 51, 100, 0).To4(), net.IPv4(203, 0, 113, 0).To4()
			for k, address := range []net.IP{refused, accepted, refused, accepted} {
				q := new(dns.Msg)
				q.SetQuestion("example.org.", dns.TypeA)
				q.SetEdns0(1232, false)
				q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: address,
				}}
				r, err := dns.Exchange(q, udp)
				if err != nil {
					t.Fatal(err)
				}
				wantRcode, want := dns.RcodeSuccess, "192.0.2.22"
				if address.Equal(refused) {
					wantRcode, want = rcode, "192.0.2.55"
				}
				if r.Rcode != wantRcode {
					t.Errorf("query %d: got %s, want %s", k, dns.RcodeToString[r.Rcode], dns.RcodeToString[wantRcode])
				} else if rcode := r.Rcode; rcode == dns.RcodeSuccess {
					if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != want {
						t.Errorf("query %d: got %v, want %s", k, r.Answer, want)
					}
				}
				if option := subnetOption(r); option == nil || option.SourceScope != 24 || !option.Address.Equal(address) {
					t.Errorf("query %d: got ECS option %v, want %s/24/24", k, option, address)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			// Refused, retried, accepted: the last two queries are answered from the cache.
			if queries != 3 {
				t.Errorf("upstream got %d queries, want 3", queries)
			}
		})
	}
}
