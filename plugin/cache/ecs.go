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

// Use ::/0 as wildcard key for queries without ECS (both v4 and v6)
var zeroSubnet = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}

// zeroSubnet only covers IPv6 networks: iptree keeps IPv4 and IPv6 in separate
// trees, so answers valid for all networks are also stored for this one.
var zeroSubnetV4 = net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}

// Use 0.0.0.0/0 as wildcard key for private ECS queries (both v4 and v6)
// (i.e. those were the client explicitly asked via ECS to not pass our IP to upstreams)
var privateZeroSubnet = net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}

// Class (see clientSubnet.exactMatch) of answers to queries without ECS: they may be
// tailored to our own address, so they are only valid for other queries without ECS.
var noSubnet = net.IPNet{}

var errSubnetMismatch = errors.New("dropped response with an ECS option not matching the query")

// clientSubnet holds the ECS (RFC 7871) state of a query.
type clientSubnet struct {
	subnet     *net.IPNet        // network used for cache lookups.
	exactMatch *net.IPNet        // network of answers valid only for the same SOURCE PREFIX-LENGTH.
	ecs        *dns.EDNS0_SUBNET // ECS option sent to the next plugin, nil if there was none.
	client     *dns.EDNS0_SUBNET // ECS option received from the client, nil if there was none.
}

// noClientSubnet is the state of a query without an ECS option.
var noClientSubnet = clientSubnet{subnet: &zeroSubnet, exactMatch: &noSubnet}

// parseClientSubnet extracts the ECS state from req, limiting the prefix length
// of its ECS option to the maximum cacheable one.
func (c *Cache) parseClientSubnet(req *dns.Msg) clientSubnet {
	subnet := &zeroSubnet
	exactMatch := &noSubnet
	o := req.IsEdns0()
	var ecs, client *dns.EDNS0_SUBNET
	var ok bool
	if o != nil {
		for _, s := range o.Option {
			if ecs, ok = s.(*dns.EDNS0_SUBNET); ok {
				// Section 7.1.1, "Recursive Resolvers".
				// If the triggering query included an ECS option itself, it MUST be
				// examined for its SOURCE PREFIX-LENGTH.  The Recursive Resolver's
				// outgoing query MUST then set SOURCE PREFIX-LENGTH to the shorter of
				// the incoming query's SOURCE PREFIX-LENGTH or the server's maximum
				// cacheable prefix length.

				// Section 7.1.3, "Forwarding Resolvers".
				// Forwarding Resolvers essentially appear to be Stub Resolvers to
				// whatever Recursive Resolver is ultimately handling the query, but
				// they look like a Recursive Resolver to their client.  A Forwarding
				// Resolver using this option MUST prepare it as described in
				// Section 7.1.1, "Recursive Resolvers".

				received := *ecs
				client = &received
				ecs.SourceScope = 0

				// Normalize
				if temp := ecs.Address.To4(); temp != nil && ecs.Family == 1 {
					ecs.Address = temp
				}

				var mask net.IPMask
				exactMatch = &zeroSubnet
				if ecs.Family == 1 {
					// If SOURCE PREFIX-LENGTH is shorter than the configured maximum and
					// SCOPE PREFIX-LENGTH is longer than SOURCE PREFIX-LENGTH, store SOURCE
					// PREFIX-LENGTH bits of ADDRESS, and then mark the response as valid
					// only to answer client queries that specify exactly the same SOURCE
					// PREFIX-LENGTH in their own ECS option.
					//
					// Weirdly, this means to cache by the requested prefix, instead of the returned one
					// i.e. req: 10.0.0.0/8 (max is 16), response covers only 10.0.0.0/24, cache for 10.0.0.0/8
					// and only for queries that have an ECS option with subnet /8 and address 10.0.0.0, i.e.
					// **exact matches only**, do NOT cache for 10.0.0.0/24 or 10.0.1.0/24 even if it falls inside of 10.0.0.0/8
					//
					if ecs.SourceNetmask < c.mask_v4_size {
						exactMatch = &net.IPNet{IP: ecs.Address.Mask(net.CIDRMask(int(ecs.SourceNetmask), 32)), Mask: net.CIDRMask(int(ecs.SourceNetmask), 32)}
					}
					ecs.SourceNetmask = min(ecs.SourceNetmask, c.mask_v4_size)
					mask = net.CIDRMask(int(ecs.SourceNetmask), 32)
				} else {
					if ecs.SourceNetmask < c.mask_v6_size {
						exactMatch = &net.IPNet{IP: ecs.Address.Mask(net.CIDRMask(int(ecs.SourceNetmask), 128)), Mask: net.CIDRMask(int(ecs.SourceNetmask), 128)}
					}
					ecs.SourceNetmask = min(ecs.SourceNetmask, c.mask_v6_size)
					mask = net.CIDRMask(int(ecs.SourceNetmask), 128)
				}
				ecs.Address = ecs.Address.Mask(mask)
				if ecs.SourceNetmask == 0 {
					subnet = &privateZeroSubnet
					exactMatch = &privateZeroSubnet
				} else {
					subnet = &net.IPNet{IP: ecs.Address, Mask: mask}
				}
				// The next plugins may modify the option.
				sent := *ecs
				ecs = &sent
				break
			}
		}
	}

	return clientSubnet{subnet: subnet, exactMatch: exactMatch, ecs: ecs, client: client}
}

// setResponseOption makes the ECS option of m, a response to the client, match
// the one sent by the client: it is present only if the client sent one, and its
// FAMILY, SOURCE PREFIX-LENGTH and ADDRESS are the same (RFC 7871 section 7.2).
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

// place returns where to store res: the class and the network of its item, and the
// SCOPE PREFIX-LENGTH for the client. It returns false if the ECS option of res does
// not match the one of the query: the full response must be dropped in that case.
func (cs clientSubnet) place(res *dns.Msg) (*net.IPNet, *net.IPNet, uint8, bool) {
	o := res.IsEdns0()
	subnet := cs.subnet
	exactMatch := &zeroSubnet // class of the answer: valid for all covered queries by default.
	scope := uint8(0)         // SCOPE PREFIX-LENGTH for the client.
	hadEcs := false
	if o != nil {
		for _, s := range o.Option {
			if ecs, ok := s.(*dns.EDNS0_SUBNET); ok {
				hadEcs = true
				scope = ecs.SourceScope

				// https://www.rfc-editor.org/rfc/rfc7871#section-7.3
				// If FAMILY, SOURCE PREFIX-LENGTH, and SOURCE PREFIX-LENGTH bits of
				// ADDRESS in the response don't match the non-zero fields in the
				// corresponding query, the full response MUST be dropped.

				// If the query had no ECS, drop:
				// the RFC doesn't explicitly require this,
				// but it seems like the correct behavior.
				if cs.ecs == nil {
					return nil, nil, 0, false
				}

				if cs.ecs.Family != 0 && ecs.Family != cs.ecs.Family {
					return nil, nil, 0, false
				}

				// This part is weird: https://www.rfc-editor.org/rfc/rfc7871#section-11 says that
				// "the ECS option in a response packet MUST contain the
				// full FAMILY, ADDRESS, and SOURCE PREFIX-LENGTH fields from the
				// corresponding query"
				//
				// Which means that if there is a mismatch in the source netmask, we must drop;
				//
				// but https://www.rfc-editor.org/rfc/rfc7871#section-7.3 says
				// "If FAMILY, SOURCE PREFIX-LENGTH, and SOURCE PREFIX-LENGTH bits of
				// ADDRESS in the response don't match the non-zero fields in the
				// corresponding query, the full response MUST be dropped."
				//
				// Which implies that if the source netmask is 0, comparison should be skipped;
				//
				// And also
				// "In a response to a query that specified only SOURCE
				// PREFIX-LENGTH for privacy masking, the FAMILY and ADDRESS fields MUST
				// contain the appropriate non-zero information that the Authoritative
				// Nameserver used to generate the answer, so that it can be cached
				// accordingly."
				//
				// Which also implies that requests with a 0 source prefix may return a non-zero address...
				//
				// So if the source netmask is 0, source prefix and address are not compared: the
				// response is only used for other queries with a source netmask of 0 anyway.
				// Otherwise responses with a non-matching source prefix or address are dropped.
				if cs.ecs.SourceNetmask != 0 && ecs.SourceNetmask != cs.ecs.SourceNetmask {
					return nil, nil, 0, false
				}
				if cs.ecs.SourceNetmask != 0 && !ecs.Address.Equal(cs.ecs.Address) {
					return nil, nil, 0, false
				}

				// Records that are cached as /0 because of a query's SOURCE PREFIX-
				// LENGTH of 0 MUST be distinguished from those that are cached as /0
				// because of a response's SCOPE PREFIX-LENGTH of 0.  The former should
				// only be used for other /0 queries that the Intermediate Resolver
				// receives, but the latter is suitable as a response for all networks.
				if cs.ecs.SourceNetmask == 0 {
					subnet = &privateZeroSubnet
				}

				// If SCOPE PREFIX-LENGTH is not longer than SOURCE PREFIX-LENGTH, store
				// SCOPE PREFIX-LENGTH bits of ADDRESS, and then mark the response as
				// valid for all addresses that fall within that range.
				if ecs.SourceScope < ecs.SourceNetmask { // The ecs.SourceScope == ecs.SourceNetmask case is handled by default
					// req 10.0.0.0/24, resp valid for 10.0.0.0/8

					if ecs.SourceScope == 0 {
						subnet = &zeroSubnet
						break
					}
					var mask net.IPMask
					if ecs.Family == 1 {
						mask = net.CIDRMask(int(ecs.SourceScope), 32)
					} else {
						mask = net.CIDRMask(int(ecs.SourceScope), 128)
					}
					subnet = &net.IPNet{
						IP:   subnet.IP.Mask(mask),
						Mask: mask,
					}
				} else if ecs.SourceScope > ecs.SourceNetmask {
					// req 10.0.0.0/8, resp valid only for 10.0.0.0/24 (and not i.e. 10.0.0.1/24, which is in 10.0.0.0/8)

					// A SCOPE PREFIX-LENGTH value longer than SOURCE PREFIX-LENGTH
					// indicates that the provided prefix length was not specific enough to
					// select the most appropriate Tailored Response.  Future queries for
					// the name within the specified network SHOULD use the longer SCOPE
					// PREFIX-LENGTH.  Factors affecting whether the Recursive Resolver
					// would use the longer length include the amount of privacy masking the
					// operator wants to provide their users, and the additional resource
					// implications for the cache.
					//
					// If an Intermediate Nameserver receives a response that has a longer
					// SCOPE PREFIX-LENGTH than SOURCE PREFIX-LENGTH that it provided in its
					// query, it SHOULD still provide the result as the answer to the
					// triggering client request even if the client is in a different
					// address range.
					//
					//
					// TODO: The Intermediate Nameserver MAY instead opt to retry
					// with a longer SOURCE PREFIX-LENGTH to get a better reply before
					// responding to its client, as long as it does not exceed a SOURCE
					// PREFIX-LENGTH specified in the query that triggered resolution, but
					// this obviously has implications for the latency of the overall
					// lookup.

					// Cache implications:

					// Similarly, if SOURCE PREFIX-LENGTH is the maximum configured for the
					// cache, store SOURCE PREFIX-LENGTH bits of ADDRESS, and then mark the
					// response as valid for all addresses that fall within that range.
					//
					// Weirdly, this means to cache by the requested prefix, instead of the returned one.
					// i.e. req: 10.0.0.0/8 (max is 8), response covers only 10.0.0.0/24, cache for 10.0.0.0/8
					//
					// Implemented by default (subnet = cs.subnet)

					// If SOURCE PREFIX-LENGTH is shorter than the configured maximum and
					// SCOPE PREFIX-LENGTH is longer than SOURCE PREFIX-LENGTH, store SOURCE
					// PREFIX-LENGTH bits of ADDRESS, and then mark the response as valid
					// only to answer client queries that specify exactly the same SOURCE
					// PREFIX-LENGTH in their own ECS option.
					//
					// Weirdly, this means to cache by the requested prefix, instead of the returned one
					// i.e. req: 10.0.0.0/8 (max is 16), response covers only 10.0.0.0/24, cache for 10.0.0.0/8
					// and only for queries that have an ECS option with subnet /8 and address 10.0.0.0, i.e.
					// **exact matches only**, do NOT cache for 10.0.0.0/24 or 10.0.1.0/24 even if it falls inside of 10.0.0.0/8
					//
					if cs.exactMatch != &zeroSubnet {
						exactMatch = cs.exactMatch
					}
				}

				break
			}
		}
	}

	// If no ECS option is contained in the response, the Intermediate
	// Nameserver SHOULD treat this as being equivalent to having received a
	// SCOPE PREFIX-LENGTH of 0
	if !hadEcs {
		subnet = &zeroSubnet
	}

	// Answers to queries without ECS, or with a SOURCE PREFIX-LENGTH of 0, may be
	// tailored to our own address: only use them for the same kind of queries.
	if cs.ecs == nil || cs.ecs.SourceNetmask == 0 {
		subnet = cs.subnet
		exactMatch = cs.exactMatch
		scope = 0
	}

	return exactMatch, subnet, scope, true
}

// keys returns the cache keys which may contain an item for a query with this state.
func (cs clientSubnet) keys(qname string, qtype, qclass uint16, do, cd bool) [2]uint64 {
	return [2]uint64{
		hash(qname, qtype, qclass, do, cd, &zeroSubnet),
		hash(qname, qtype, qclass, do, cd, cs.exactMatch),
	}
}

// maxSubnets limits the number of networks stored for each cache key.
const maxSubnets = 1024

// subnetTree maps networks to items. It is immutable.
type subnetTree struct {
	tree *iptree.Tree
	size int // upper bound of the number of networks in tree.
}

// insert returns a tree which also contains i for each of networks. t may be nil.
func (t *subnetTree) insert(networks []*net.IPNet, i *item, now time.Time, staleUpTo time.Duration) *subnetTree {
	n := &subnetTree{tree: iptree.NewTree()}
	if t != nil && t.size < maxSubnets {
		*n = *t
	} else if t != nil {
		// Remove the expired items, and leave at most half of the allowed ones
		// so that this does not run for every insertion.
		// The loop must not be interrupted, Enumerate would leak a goroutine.
		for pair := range t.tree.Enumerate() {
			if n.size < maxSubnets/2 && pair.Value.(*item).ttl(now)+int(staleUpTo.Seconds()) > 0 {
				n.tree = n.tree.InsertNet(pair.Key, pair.Value)
				n.size++
			}
		}
	}
	for _, network := range networks {
		n.tree = n.tree.InsertNet(network, i)
		n.size++
	}
	return n
}

// remove returns a tree without the items of networks.
func (t *subnetTree) remove(networks []*net.IPNet) *subnetTree {
	n := *t
	for _, network := range networks {
		n.tree, _ = n.tree.DeleteByNet(network)
	}
	return &n
}

// lookup returns the item stored under k whose network is the longest match for subnet.
func lookup(c *cache.Cache[*subnetTree], k uint64, subnet *net.IPNet) (*item, bool) {
	tree, ok := c.Get(k)
	if !ok {
		return nil, false
	}
	i, ok := tree.tree.GetByNet(subnet)
	if !ok {
		return nil, false
	}
	return i.(*item), true
}
