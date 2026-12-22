package cache

import (
	"errors"
	"net"
	"time"

	"github.com/coredns/coredns/plugin/pkg/cache"

	"github.com/infobloxopen/go-trees/iptree"
	"github.com/miekg/dns"
)

// This file implements EDNS Client Subnet (ECS) support, see RFC 7871.
//
// Items are stored in trees keyed by network. The hash a tree is stored under
// includes the class of its items, which decides what queries may use them:
//
//   - sharedClass: queries from any address covered by the network of the item.
//   - a network: only ECS queries for exactly that network. Used if the upstream
//     needed a longer prefix than the one it got, and for the answers to queries
//     with a SOURCE PREFIX-LENGTH of 0.
//   - noSubnetClass: only queries without an ECS option. Their answers may be
//     tailored to our own address, without the upstream telling us.
var (
	zeroSubnetV4 = net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	zeroSubnetV6 = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}

	sharedClass   = zeroSubnetV6
	noSubnetClass = net.IPNet{}
)

// maxSubnets limits the number of networks stored for each cache key.
const maxSubnets = 1024

var errSubnetMismatch = errors.New("dropped response with an ECS option not matching the query")

// clientSubnet holds the ECS state of a query.
type clientSubnet struct {
	subnet *net.IPNet // network of the client, used for lookups.
	class  *net.IPNet // class of the items only usable by queries like this one.
	max    uint8      // maximum cacheable prefix length for the family of the query.

	ecs    *dns.EDNS0_SUBNET // option sent to the next plugin, nil if there is none.
	client *dns.EDNS0_SUBNET // option received from the client, nil if there is none.
}

// noClientSubnet is the state of a query without an ECS option.
var noClientSubnet = clientSubnet{subnet: &zeroSubnetV6, class: &noSubnetClass}

// subnetOption returns the ECS option of m, or nil if there is none.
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

// parseClientSubnet returns the ECS state of req, and limits the SOURCE
// PREFIX-LENGTH of its ECS option to the maximum cacheable one (section 7.1.1).
func (c *Cache) parseClientSubnet(req *dns.Msg) clientSubnet {
	ecs := subnetOption(req)
	if ecs == nil {
		return noClientSubnet
	}
	client := *ecs

	limit, bits := c.mask_v4_size, 32
	if ecs.Family != 1 {
		limit, bits = c.mask_v6_size, 128
	}
	ecs.SourceNetmask = min(ecs.SourceNetmask, limit)
	ecs.SourceScope = 0

	cs := clientSubnet{subnet: &zeroSubnetV4, max: limit, client: &client}
	if ecs.SourceNetmask == 0 {
		// Do not leak address bits the client, or our configuration, excluded.
		if ecs.Family == 1 {
			ecs.Address = net.IPv4zero.To4()
		} else {
			ecs.Address = net.IPv6zero
		}
	} else {
		address := ecs.Address.To16()
		if ecs.Family == 1 {
			address = ecs.Address.To4()
		}
		mask := net.CIDRMask(int(ecs.SourceNetmask), bits)
		// Do not use IP.Mask, it converts IPv4-mapped IPv6 addresses to IPv4.
		masked := make(net.IP, len(mask))
		copy(masked, address)
		for i := range masked {
			masked[i] &= mask[i]
		}
		ecs.Address = masked
		cs.subnet = &net.IPNet{IP: masked, Mask: mask}
	}
	cs.class = cs.subnet

	// The next plugins may modify the option.
	sent := *ecs
	cs.ecs = &sent
	return cs
}

// keys returns the cache keys which may contain an item for a query, the ones
// covering its network first (section 7.3.2).
func (cs clientSubnet) keys(qname string, qtype, qclass uint16, do, cd bool) [2]uint64 {
	return [2]uint64{
		hash(qname, qtype, qclass, do, cd, &sharedClass),
		hash(qname, qtype, qclass, do, cd, cs.class),
	}
}

// accepts reports whether the ECS option of res matches the one of the query.
// If it does not, the full response must be dropped (section 7.3).
func (cs clientSubnet) accepts(res *dns.Msg) bool {
	ecs := subnetOption(res)
	if ecs == nil {
		return true
	}
	if cs.ecs == nil {
		// Servers must not send the option if the query had none (section 7.2.1).
		return false
	}
	if cs.ecs.SourceNetmask == 0 {
		// Only non-zero fields of the query must match: the response may contain
		// the network used by the upstream to generate the answer.
		return true
	}
	return ecs.Family == cs.ecs.Family &&
		ecs.SourceNetmask == cs.ecs.SourceNetmask &&
		ecs.Address.Equal(cs.ecs.Address)
}

// setResponseOption makes the ECS option of m, a response to the client, match
// the one sent by the client: it is present only if the client sent one, and its
// FAMILY, SOURCE PREFIX-LENGTH and ADDRESS are the same (section 7.2).
func (cs clientSubnet) setResponseOption(m *dns.Msg, scope uint8) {
	o := m.IsEdns0()
	if o == nil {
		if cs.client == nil {
			return
		}
		m.SetEdns0(dns.DefaultMsgSize, false)
		o = m.IsEdns0()
	}

	options := make([]dns.EDNS0, 0, len(o.Option)+1)
	for _, option := range o.Option {
		if _, ok := option.(*dns.EDNS0_SUBNET); !ok {
			options = append(options, option)
		}
	}
	if cs.client != nil {
		ecs := *cs.client
		ecs.SourceScope = scope
		options = append(options, &ecs)
	}
	o.Option = options
}

// placement tells where a response is stored in the cache.
type placement struct {
	class    *net.IPNet
	networks []*net.IPNet // networks covered by the response, never empty.
	scope    uint8
}

// place returns the placement of res, which must have been accepted (section 7.3.1).
func (cs clientSubnet) place(res *dns.Msg) placement {
	if cs.ecs == nil || cs.ecs.SourceNetmask == 0 {
		return placement{class: cs.class, networks: []*net.IPNet{cs.subnet}}
	}

	// No option is equivalent to a SCOPE PREFIX-LENGTH of 0.
	scope := uint8(0)
	if ecs := subnetOption(res); ecs != nil {
		scope = ecs.SourceScope
	}

	switch source := cs.ecs.SourceNetmask; {
	case scope == 0:
		// Suitable for all addresses, of both families.
		return placement{class: &sharedClass, networks: []*net.IPNet{&zeroSubnetV4, &zeroSubnetV6}}
	case scope < source:
		mask := net.CIDRMask(int(scope), len(cs.subnet.Mask)*8)
		network := &net.IPNet{IP: make(net.IP, len(mask)), Mask: mask}
		for i := range mask {
			network.IP[i] = cs.subnet.IP[i] & mask[i]
		}
		return placement{class: &sharedClass, networks: []*net.IPNet{network}, scope: scope}
	case scope == source || source == cs.max:
		return placement{class: &sharedClass, networks: []*net.IPNet{cs.subnet}, scope: scope}
	default:
		// The prefix was too short to select the best answer: only use it for
		// queries which can't get a better one either.
		return placement{class: cs.class, networks: []*net.IPNet{cs.subnet}, scope: scope}
	}
}

// subnetTree maps networks to items. It is immutable.
type subnetTree struct {
	tree *iptree.Tree
	size int // upper bound of the number of networks in tree.
}

func (t *subnetTree) insert(networks []*net.IPNet, i *item) *subnetTree {
	n := &subnetTree{tree: iptree.NewTree()}
	if t != nil {
		*n = *t
	}
	for _, network := range networks {
		n.tree = n.tree.InsertNet(network, i)
		n.size++
	}
	return n
}

// prune returns a tree without the items that are not usable anymore, and at
// most half of the allowed ones so that it does not run for every insertion.
func (t *subnetTree) prune(now time.Time, staleUpTo time.Duration) *subnetTree {
	n := &subnetTree{tree: iptree.NewTree()}
	// The loop must not be interrupted, Enumerate would leak a goroutine.
	for pair := range t.tree.Enumerate() {
		i := pair.Value.(*item)
		if n.size < maxSubnets/2 && i.ttl(now)+int(staleUpTo.Seconds()) > 0 {
			n = n.insert([]*net.IPNet{pair.Key}, i)
		}
	}
	return n
}

// lookup returns the item stored under k with the longest network covering subnet.
func lookup(c *cache.Cache[*subnetTree], k uint64, subnet *net.IPNet) (*item, bool) {
	t, ok := c.Get(k)
	if !ok {
		return nil, false
	}
	i, ok := t.tree.GetByNet(subnet)
	if !ok {
		return nil, false
	}
	return i.(*item), true
}

// insert stores i, and returns true if another key was evicted to make room for it.
func (w *ResponseWriter) insert(c *cache.Cache[*subnetTree], key uint64, place placement, i *item) bool {
	t, ok := c.Get(key)
	if ok && t.size >= maxSubnets {
		t = t.prune(w.now(), w.staleUpTo)
	}
	return c.Add(key, t.insert(place.networks, i))
}

// removeDenials removes the denials superseded by a positive response stored at place.
func (w *ResponseWriter) removeDenials(key uint64, place placement) {
	keys := []uint64{key}
	if w.ecs != nil && w.ecs.SourceNetmask != 0 {
		// The denial may have been received with another scope.
		all := w.keys(w.state.Name(), w.state.QType(), w.state.QClass(), w.do, w.cd)
		keys = all[:]
	}
	for _, k := range keys {
		t, ok := w.ncache.Get(k)
		if !ok {
			continue
		}
		n := &subnetTree{tree: t.tree}
		for _, network := range place.networks {
			n.tree, _ = n.tree.DeleteByNet(network)
		}
		for range n.tree.Enumerate() {
			n.size++
		}
		if n.size == 0 {
			w.ncache.Remove(k)
		} else {
			w.ncache.Add(k, n)
		}
	}
}
