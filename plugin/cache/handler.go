package cache

import (
	"context"
	"math"
	"net"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/metrics"
	"github.com/coredns/coredns/plugin/pkg/cache"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

// ServeDNS implements the plugin.Handler interface.
func (c *Cache) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	// The cache only handles QUERY messages. In particular, an UPDATE can
	// have the same zone name and QTYPE as a cached query, but must always
	// reach the authoritative handler instead of being answered from cache.
	if r.Opcode != dns.OpcodeQuery {
		return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, r)
	}

	rc := r.Copy() // We potentially modify r, to prevent other plugins from seeing this (r is a pointer), copy r into rc.
	state := request.Request{W: w, Req: rc}
	do := state.Do()
	cd := r.CheckingDisabled
	ad := r.AuthenticatedData

	if !plugin.Zones(c.Zones).Contains(state.Name()) || plugin.Zones(c.bypass).Contains(state.Name()) {
		return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, rc)
	}

	now := c.now()
	server := metrics.WithServer(ctx)

	// On cache refresh, we will just use the DO bit from the incoming query for the refresh since we key our cache
	// with the query DO bit. That means two separate cache items for the query DO bit true or false. In the situation
	// in which upstream doesn't support DNSSEC, the two cache items will effectively be the same. Regardless, any
	// DNSSEC RRs in the response are written to cache with the response.

	// This also limits the prefix length sent to the next plugin.
	cs := c.parseClientSubnet(rc)
	i := c.getIfNotStale(now, state, cs, server)
	if i == nil {
		refreshState := authenticatedRefreshState(state)
		crr := &ResponseWriter{ResponseWriter: w, Cache: c, state: refreshState, server: server, do: do, ad: ad, cd: cd,
			clientSubnet: cs, nexcept: c.nexcept, pexcept: c.pexcept, wildcardFunc: wildcardFunc(ctx)}
		ret, err := c.doRefresh(ctx, refreshState, crr)
		if crr.mismatched && crr.lastResponse == nil {
			ret, err = dns.RcodeServerFailure, errSubnetMismatch
		}
		// The next plugin can fail without writing a response, e.g. forward when
		// the upstream times out. In that case the failure never reaches
		// ResponseWriter.WriteMsg, so it is not cached and every client retry
		// hits the upstream again. Store a SERVFAIL bounded by the servfail TTL
		// so identical queries are answered from the cache while it is valid.
		// A canceled request context (e.g. a canceled DoH request) is not an
		// upstream failure, so it must not poison the shared failure cache.
		if err != nil && ret == dns.RcodeServerFailure && ctx.Err() == nil && crr.lastResponse == nil && c.failttl > 0 {
			crr.cacheServerFailure(refreshState.Req)
		}
		return ret, err
	}
	ttl := i.ttl(now)
	stale := ttl <= 0
	if stale {
		// serve stale behavior
		if c.verifyStale {
			failureRecheck := c.staleRecheck
			nowFunc := c.now
			trackRefresh := failureRecheck > 0 || c.verifyStaleTimeout > 0
			if !trackRefresh || i.beginRefresh(now, failureRecheck) {
				refreshState := authenticatedRefreshState(state)
				crr := &ResponseWriter{ResponseWriter: w, Cache: c, state: refreshState, server: server, do: do, ad: ad, cd: cd, clientSubnet: cs}
				if c.verifyStaleTimeout > 0 {
					// Background verify: cache the response but do not write to the wire.
					// On timeout, we serve the stale entry below and let the goroutine continue.
					crr.prefetch = true
				}
				cw := newVerifyStaleResponseWriter(crr)
				if c.verifyStaleTimeout == 0 {
					ret, err := c.doRefresh(ctx, refreshState, cw)
					if trackRefresh {
						i.endRefresh(nowFunc(), failureRecheck, cw.refreshed)
					}
					if cw.refreshed {
						return ret, err
					}
				} else if served, ret, err := c.verifyWithTimeout(ctx, refreshState, w, cw, r, do, ad, i, failureRecheck, nowFunc); served {
					return ret, err
				}
			}
		}

		// Adjust the time to get a 0 TTL in the reply built from a stale item.
		now = now.Add(time.Duration(ttl) * time.Second)
		if !c.verifyStale {
			c.tryPrefetch(ctx, i, server, rc, do, cd, cs, now, true)
		}
		servedStale.WithLabelValues(server, c.zonesMetricLabel, c.viewMetricLabel).Inc()
	} else if c.shouldPrefetch(i, now) {
		c.tryPrefetch(ctx, i, server, rc, do, cd, cs, now, false)
	}

	if i.wildcard != "" {
		// Set wildcard source record name to metadata
		metadata.SetValueFunc(ctx, "zone/wildcard", func() string {
			return i.wildcard
		})
	}

	if c.keepttl {
		// If keepttl is enabled we fake the current time to the stored
		// one so that we always get the original TTL
		now = i.stored
	}
	var resp *dns.Msg
	if stale && c.staleTTL > 0 {
		staleTTL := uint32(c.staleTTL / time.Second) // #nosec G115 -- configuration parsing bounds this to the DNS TTL range.
		resp = i.toMsgWithTTL(r, staleTTL, do, ad)
	} else {
		resp = i.toMsg(r, now, do, ad)
	}
	cs.setResponseOption(resp, i.scope)
	w.WriteMsg(resp)
	return dns.RcodeSuccess, nil
}

func wildcardFunc(ctx context.Context) func() string {
	return func() string {
		// Get wildcard source record name from metadata
		if f := metadata.ValueFunc(ctx, "zone/wildcard"); f != nil {
			return f()
		}
		return ""
	}
}

// tryPrefetch dispatches a background prefetch for i if one is not already in
// flight. The CAS on i.refreshing ensures at most one prefetch goroutine per
// item, so prefetch load scales with distinct stale keys rather than QPS.
func (c *Cache) tryPrefetch(ctx context.Context, i *item, server string, req *dns.Msg, do, cd bool, cs clientSubnet, now time.Time, stale bool) {
	failureRecheck := time.Duration(0)
	if stale {
		failureRecheck = c.staleRecheck
	}
	nowFunc := c.now
	if !i.beginRefresh(nowFunc(), failureRecheck) {
		return
	}
	cw := newPrefetchResponseWriter(server, req, do, cd, cs, c)
	go func() {
		refreshed := c.doPrefetch(ctx, cw, i, now, stale)
		i.endRefresh(nowFunc(), failureRecheck, refreshed)
	}()
}

func (c *Cache) doPrefetch(ctx context.Context, cw *ResponseWriter, i *item, now time.Time, stale bool) bool {
	// Use a fresh metadata map to avoid concurrent writes to the original request's metadata.
	ctx = metadata.ContextWithMetadata(ctx)
	cachePrefetches.WithLabelValues(cw.server, c.zonesMetricLabel, c.viewMetricLabel).Inc()
	refreshed := true
	if stale {
		refreshWriter := newVerifyStaleResponseWriter(cw)
		c.doRefresh(ctx, cw.state, refreshWriter)
		refreshed = refreshWriter.refreshed
	} else {
		c.doRefresh(ctx, cw.state, cw)
	}
	if !refreshed {
		return false
	}

	// When prefetching we loose the item i, and with it the frequency
	// that we've gathered sofar. See we copy the frequencies info back
	// into the new item that was stored in the cache.
	if i1 := c.exists(cw.state.Name(), cw.state.QType(), cw.state.QClass(), cw.do, cw.cd, cw.clientSubnet); i1 != nil {
		i1.Reset(now, i.Hits())
	}
	return true
}

func (c *Cache) doRefresh(ctx context.Context, state request.Request, cw dns.ResponseWriter) (int, error) {
	return plugin.NextOrFailure(c.Name(), c.Next, ctx, cw, state.Req)
}

// verifyWithTimeout runs the upstream verify in a background goroutine and races it
// against verifyStaleTimeout. If the verify completes within the timeout and the
// response is accepted by verifyStaleResponseWriter, the freshly cached entry is
// served to the client and served is true. Otherwise served is false and the caller
// falls through to serve stale; the goroutine continues to run and any cacheable
// response updates the cache without writing to the detached client connection.
func (c *Cache) verifyWithTimeout(ctx context.Context, state request.Request, w dns.ResponseWriter, cw *verifyStaleResponseWriter, r *dns.Msg, do, ad bool, i *item, failureRecheck time.Duration, now func() time.Time) (served bool, code int, err error) {
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	refreshCtx := metadata.ContextWithMetadata(ctx)
	for label, valueFunc := range metadata.ValueFuncs(ctx) {
		metadata.SetValueFunc(refreshCtx, label, valueFunc)
	}
	go func() {
		rc, re := c.doRefresh(refreshCtx, state, cw)
		i.endRefresh(now(), failureRecheck, cw.refreshed)
		done <- result{rc, re}
	}()
	timer := time.NewTimer(c.verifyStaleTimeout)
	defer timer.Stop()
	select {
	case res := <-done:
		if !cw.refreshed {
			return false, 0, nil
		}
		if cw.response == nil {
			return true, res.code, res.err
		}
		response := cw.response
		if cw.item != nil {
			now := c.now()
			if c.keepttl {
				now = cw.item.stored
			}
			response = cw.item.toMsg(r, now, do, ad)
			cw.setResponseOption(response, cw.item.scope)
		}
		if err := w.WriteMsg(response); err != nil {
			return true, dns.RcodeServerFailure, err
		}
		return true, dns.RcodeSuccess, nil
	case <-timer.C:
		return false, 0, nil
	}
}

func (c *Cache) shouldPrefetch(i *item, now time.Time) bool {
	if c.prefetch <= 0 {
		return false
	}
	i.Update(c.duration, now)
	threshold := int(math.Ceil(float64(c.percentage) / 100 * float64(i.origTTL)))
	return i.Hits() >= c.prefetch && i.ttl(now) <= threshold
}

func authenticatedRefreshState(state request.Request) request.Request {
	state.Req = state.Req.Copy()
	state.Req.AuthenticatedData = true
	return state
}

// Name implements the Handler interface.
func (c *Cache) Name() string { return "cache" }

// getIfNotStale returns an item if it exists in the cache and has not expired.
func (c *Cache) getIfNotStale(now time.Time, state request.Request, cs clientSubnet, server string) *item {
	cacheRequests.WithLabelValues(server, c.zonesMetricLabel, c.viewMetricLabel).Inc()

	// RFC 7871 section 7.3.2: if no covering entry is found and SOURCE
	// PREFIX-LENGTH is shorter than the configured maximum length allowed for
	// the cache, repeat the cache lookup for an entry that exactly matches
	// SOURCE PREFIX-LENGTH.
	keys := cs.keys(state.Name(), state.QType(), state.QClass(), state.Do(), state.Req.CheckingDisabled)
	if i := c.getKeysIfNotStale(keys, now, state, cs.subnet, server); i != nil {
		return i
	}

	cacheMisses.WithLabelValues(server, c.zonesMetricLabel, c.viewMetricLabel).Inc()
	return nil
}

// lookupUsable returns the item stored under keys with the longest network covering
// subnet that is not expired, or a stale one if there is none. pick returns the item
// to use for a stored one, or nil.
func (c *Cache) lookupUsable(items *cache.Cache[*subnetTree], keys [2]uint64, now time.Time, subnet *net.IPNet, pick func(*item) *item) *item {
	var stale *item
	for _, k := range keys {
		for network := subnet; ; {
			stored, ok := lookup(items, k, network)
			if !ok {
				break
			}
			if i := pick(stored); i != nil {
				ttl := i.ttl(now)
				if ttl > 0 {
					return i
				}
				if stale == nil && c.staleUpTo > 0 && -ttl < int(c.staleUpTo.Seconds()) {
					stale = i
				}
			}
			if stored.prefix == 0 {
				break
			}
			// Expired: it must not hide the items of larger networks.
			mask := net.CIDRMask(int(stored.prefix)-1, len(network.IP)*8)
			network = &net.IPNet{IP: network.IP.Mask(mask), Mask: mask}
		}
	}
	return stale
}

func (c *Cache) getKeysIfNotStale(keys [2]uint64, now time.Time, state request.Request, subnet *net.IPNet, server string) *item {
	if c.preferPositive && c.staleUpTo > 0 {
		answering := func(i *item) *item { return i.answeringItem(state) }
		if i := c.lookupUsable(c.pcache, keys, now, subnet, answering); i != nil {
			cacheHits.WithLabelValues(server, Success, c.zonesMetricLabel, c.viewMetricLabel).Inc()
			return i
		}
	}

	matching := func(i *item) *item {
		if i.matches(state) {
			return i
		}
		return nil
	}
	if i := c.lookupUsable(c.ncache, keys, now, subnet, matching); i != nil {
		// SERVFAIL is transient; prefer a valid positive cache entry if one
		// exists, so a cached SERVFAIL does not shadow a previously good answer.
		// Also prefer a fresh one if the denial is stale or covers a larger network,
		// see RFC 7871 section 7.3.2.
		if p := c.lookupUsable(c.pcache, keys, now, subnet, matching); p != nil {
			if i.Rcode == dns.RcodeServerFailure || (p.ttl(now) > 0 && (i.ttl(now) <= 0 || p.prefix > i.prefix)) {
				cacheHits.WithLabelValues(server, Success, c.zonesMetricLabel, c.viewMetricLabel).Inc()
				return p
			}
		}
		cacheHits.WithLabelValues(server, Denial, c.zonesMetricLabel, c.viewMetricLabel).Inc()
		return i
	}
	if i := c.lookupUsable(c.pcache, keys, now, subnet, matching); i != nil {
		cacheHits.WithLabelValues(server, Success, c.zonesMetricLabel, c.viewMetricLabel).Inc()
		return i
	}
	return nil
}

// exists unconditionally returns an item if it exists in the cache.
func (c *Cache) exists(name string, qtype, qclass uint16, do, cd bool, cs clientSubnet) *item {
	for _, k := range cs.keys(name, qtype, qclass, do, cd) {
		if i, ok := lookup(c.ncache, k, cs.subnet); ok {
			return i
		}
		if i, ok := lookup(c.pcache, k, cs.subnet); ok {
			return i
		}
	}
	return nil
}
