package ecs

import (
	"context"
	"net"
	"testing"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

func newEcs(t *testing.T, input string) (*Ecs, error) {
	t.Helper()
	c := caddy.NewTestController("dns", input)
	if err := setup(c); err != nil {
		return nil, err
	}
	plugins := dnsserver.GetConfig(c).Plugin
	return plugins[len(plugins)-1](nil).(*Ecs), nil
}

func TestSetup(t *testing.T) {
	for _, tc := range []struct {
		input     string
		shouldErr bool
		v4, v6    uint8
	}{
		{"ecs", false, 24, 56},
		{"ecs {\n}", false, 24, 56},
		{"ecs {\nmask_v4 16\n}", false, 16, 56},
		{"ecs {\nmask_v6 48\n}", false, 24, 48},
		{"ecs {\nmask_v4 16\nmask_v6 48\n}", false, 16, 48},
		{"ecs {\nmask_v6 48\nmask_v4 16\n}", false, 16, 48},
		{"ecs {\nmask_v4\n}", true, 0, 0},
		{"ecs {\nmask_v4 a\n}", true, 0, 0},
		{"ecs {\nmask_v4 33\n}", true, 0, 0},
		{"ecs {\nmask_v6 129\n}", true, 0, 0},
		{"ecs {\nmask_v4 16\nmask_v6 129\n}", true, 0, 0},
		{"ecs {\nmask_v4 16 17\n}", true, 0, 0},
		{"ecs {\nunknown 16\n}", true, 0, 0},
	} {
		e, err := newEcs(t, tc.input)
		if (err != nil) != tc.shouldErr {
			t.Errorf("%q: unexpected error %v", tc.input, err)
			continue
		}
		if err == nil && (e.v4MaskSize != tc.v4 || e.v6MaskSize != tc.v6) {
			t.Errorf("%q: got /%d and /%d, want /%d and /%d", tc.input, e.v4MaskSize, e.v6MaskSize, tc.v4, tc.v6)
		}
	}
}

func subnet(m *dns.Msg) string {
	if o := m.IsEdns0(); o != nil {
		for _, option := range o.Option {
			if ecs, ok := option.(*dns.EDNS0_SUBNET); ok {
				return ecs.String()
			}
		}
	}
	return ""
}

func TestEcs(t *testing.T) {
	const own = "192.0.2.0/25/0"
	for _, tc := range []struct {
		name         string
		remote       string
		edns, ecs    bool
		wantUpstream string
		want         string
	}{
		{"IPv4", "198.51.100.7", true, false, "198.51.100.0/24/0", ""},
		{"IPv4 without EDNS", "198.51.100.7", false, false, "198.51.100.0/24/0", ""},
		{"IPv6", "2001:db8:1:2ff::7", true, false, "[2001:db8:1:200::]/56/0", ""},
		{"private", "10.0.0.7", true, false, "", ""},
		{"loopback", "127.0.0.1", true, false, "", ""},
		{"option of the client", "198.51.100.7", true, true, own, own},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := newEcs(t, "ecs")
			if err != nil {
				t.Fatal(err)
			}
			upstream := ""
			e.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
				upstream = subnet(r)
				m := new(dns.Msg)
				m.SetReply(r)
				if o := r.IsEdns0(); o != nil {
					m.Extra = append(m.Extra, dns.Copy(o))
				}
				return dns.RcodeSuccess, w.WriteMsg(m)
			})

			r := new(dns.Msg)
			r.SetQuestion("example.org.", dns.TypeA)
			if tc.edns {
				r.SetEdns0(4096, false)
			}
			if tc.ecs {
				r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 25, Address: net.IPv4(192, 0, 2, 0).To4(),
				}}
			}
			rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: tc.remote})
			if _, err := e.ServeDNS(context.TODO(), rec, r); err != nil {
				t.Fatal(err)
			}
			if upstream != tc.wantUpstream {
				t.Errorf("upstream got ECS option %q, want %q", upstream, tc.wantUpstream)
			}
			if got := subnet(rec.Msg); got != tc.want {
				t.Errorf("client got ECS option %q, want %q", got, tc.want)
			}
			if !tc.edns && rec.Msg.IsEdns0() != nil {
				t.Error("client without EDNS got an OPT record")
			}
		})
	}
}
