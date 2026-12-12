// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package gatewayapi

import (
	"sort"

	"github.com/envoyproxy/gateway/internal/gatewayapi/resource"
	"github.com/envoyproxy/gateway/internal/ir"
)

type XdsIRRoutes []*ir.HTTPRoute

func (x XdsIRRoutes) Len() int      { return len(x) }
func (x XdsIRRoutes) Swap(i, j int) { x[i], x[j] = x[j], x[i] }
func (x XdsIRRoutes) Less(i, j int) bool {
	// 0. Sort based on hostname specificity: routes with an exact hostname
	// outrank routes with a wildcard hostname, and routes with a more specific
	// wildcard (longer suffix) outrank routes with a less specific one,
	// regardless of their creation timestamps. This only affects routes that
	// resolve to the same hostname, where Envoy matches routes in order; routes
	// resolving to distinct hostnames are matched against distinct virtual
	// hosts, where Envoy already prefers exact over wildcard domains, so
	// ordering them here has no functional effect.
	// Comparing unconditionally (rather than only when both routes share the
	// same resolved hostname) keeps the comparator a valid strict weak ordering.
	sI, sJ := hostnameSpecificity(x[i].OriginalHostname), hostnameSpecificity(x[j].OriginalHostname)
	if sI != sJ {
		// Less specific hostnames sort first; the sort is reversed below.
		return sI < sJ
	}

	// 1. Sort based on path match type
	// Exact > RegularExpression > PathPrefix
	if x[i].PathMatch != nil {
		if x[i].PathMatch.Exact != nil {
			if x[j].PathMatch != nil {
				if x[j].PathMatch.SafeRegex != nil {
					return false
				}
				if x[j].PathMatch.Prefix != nil {
					return false
				}
			}
		}
		if x[i].PathMatch.SafeRegex != nil {
			if x[j].PathMatch != nil {
				if x[j].PathMatch.Exact != nil {
					return true
				}
				if x[j].PathMatch.Prefix != nil {
					return false
				}
			}
		}
		if x[i].PathMatch.Prefix != nil {
			if x[j].PathMatch != nil {
				if x[j].PathMatch.Exact != nil {
					return true
				}
				if x[j].PathMatch.SafeRegex != nil {
					return true
				}
			}
		}
	}

	// Equal case

	// 2. Sort based on characters in a matching path.
	pCountI := pathMatchCount(x[i].PathMatch)
	pCountJ := pathMatchCount(x[j].PathMatch)
	if pCountI < pCountJ {
		return true
	}
	if pCountI > pCountJ {
		return false
	}
	// Equal case

	// 3. Sort based on the number of Header matches.
	// When the number is same, sort based on number of Exact Header matches.
	hCountI := len(x[i].HeaderMatches)
	hCountJ := len(x[j].HeaderMatches)
	if hCountI < hCountJ {
		return true
	}
	if hCountI > hCountJ {
		return false
	}

	hExtNumberI := numberOfExactMatches(x[i].HeaderMatches)
	hExtNumberJ := numberOfExactMatches(x[j].HeaderMatches)
	if hExtNumberI < hExtNumberJ {
		return true
	}
	if hExtNumberI > hExtNumberJ {
		return false
	}
	// Equal case

	// 4. Sort based on the number of Cookie matches.
	// When the number is same, sort based on number of Exact Cookie matches.
	cCountI := len(x[i].CookieMatches)
	cCountJ := len(x[j].CookieMatches)
	if cCountI < cCountJ {
		return true
	}
	if cCountI > cCountJ {
		return false
	}

	cExtNumberI := numberOfExactMatches(x[i].CookieMatches)
	cExtNumberJ := numberOfExactMatches(x[j].CookieMatches)
	if cExtNumberI < cExtNumberJ {
		return true
	}
	if cExtNumberI > cExtNumberJ {
		return false
	}
	// Equal case

	// 4. Sort based on the number of Query param matches.
	// When the number is same, sort based on number of Exact Query param matches.
	qCountI := len(x[i].QueryParamMatches)
	qCountJ := len(x[j].QueryParamMatches)
	if qCountI < qCountJ {
		return true
	}
	if qCountI > qCountJ {
		return false
	}

	qExtNumberI := numberOfExactMatches(x[i].QueryParamMatches)
	qExtNumberJ := numberOfExactMatches(x[j].QueryParamMatches)
	return qExtNumberI < qExtNumberJ
}

// sortXdsIR sorts the xdsIR based on the match precedence
// defined in the Gateway API spec.
// https://gateway-api.sigs.k8s.io/reference/api-spec/main/spec/#gateway.networking.k8s.io/v1.HTTPRouteRule
func sortXdsIRMap(xdsIR resource.XdsIRMap) {
	for _, irItem := range xdsIR {
		for _, http := range irItem.HTTP {
			if !http.PreserveRouteOrder {
				// descending order
				sort.Stable(sort.Reverse(XdsIRRoutes(http.Routes)))
			}
		}
		// TCP routes have no match criteria to sort on; order them by hostname
		// specificity so that, when the hostnames of several routes intersect
		// into the same SNIs, the most specific route is programmed first
		// regardless of creation timestamps.
		for _, tcp := range irItem.TCP {
			sort.Stable(sort.Reverse(xdsTCPRoutes(tcp.Routes)))
			resolveTCPRouteSNIConflicts(tcp)
		}
	}
}

// resolveTCPRouteSNIConflicts ensures that every SNI of a TCP listener is owned
// by exactly one route. Envoy rejects listeners that define multiple filter
// chains with the same matching rules, so when the hostnames of several routes
// intersect into the same SNI, only the most specific route keeps it: routes
// are walked in sorted (most specific first) order, and an SNI is removed from
// a route when an earlier route matches it at least as specifically. Routes
// that lose all their SNIs are dropped, since a filter chain without server
// names would match every connection.
func resolveTCPRouteSNIConflicts(tcpListener *ir.TCPListener) {
	type sniClaim struct {
		hostname    string
		specificity int
	}

	claims := make([]sniClaim, 0, len(tcpListener.Routes))
	kept := make([]*ir.TCPRoute, 0, len(tcpListener.Routes))
	for _, route := range tcpListener.Routes {
		if route.TLS == nil || route.TLS.TLSInspectorConfig == nil {
			kept = append(kept, route)
			continue
		}
		snIs := route.TLS.TLSInspectorConfig.SNIs
		owned := make([]string, 0, len(snIs))
		for _, sni := range snIs {
			covered := false
			for _, claim := range claims {
				if claim.specificity >= hostnameSpecificity(sni) &&
					hostnameMatches(claim.hostname, sni) {
					covered = true
					break
				}
			}
			if !covered {
				owned = append(owned, sni)
			}
		}
		if len(owned) == 0 {
			continue
		}
		for _, sni := range owned {
			claims = append(claims, sniClaim{
				hostname:    sni,
				specificity: hostnameSpecificity(sni),
			})
		}
		route.TLS.TLSInspectorConfig.SNIs = owned
		kept = append(kept, route)
	}
	if len(kept) == len(tcpListener.Routes) {
		return
	}
	if len(kept) == 0 {
		tcpListener.Routes = nil
		return
	}
	tcpListener.Routes = kept
}

type xdsTCPRoutes []*ir.TCPRoute

func (x xdsTCPRoutes) Len() int      { return len(x) }
func (x xdsTCPRoutes) Swap(i, j int) { x[i], x[j] = x[j], x[i] }
func (x xdsTCPRoutes) Less(i, j int) bool {
	// More specific hostnames sort last; the sort is reversed above.
	// The specificity is computed per route, from its most specific hostname,
	// and therefore applies to every SNI of the route. A route that also
	// matches an SNI exactly through one of its other hostnames outranks a
	// route that only matches it through an equally specific wildcard. This is
	// an approximation: a per-SNI precedence would require one filter chain per
	// (route, SNI) pair.
	return routeHostnamesSpecificity(x[i].OriginalHostnames) < routeHostnamesSpecificity(x[j].OriginalHostnames)
}

// routeHostnamesSpecificity ranks a set of route hostnames by the specificity
// of the most specific one. A route without hostnames matches every hostname
// the listener serves, making it the least specific.
func routeHostnamesSpecificity(hostnames []string) int {
	specificity := -1
	for _, hostname := range hostnames {
		if s := hostnameSpecificity(hostname); s > specificity {
			specificity = s
		}
	}
	return specificity
}

func pathMatchCount(pathMatch *ir.StringMatch) int {
	if pathMatch != nil {
		if pathMatch.Exact != nil {
			return len(*pathMatch.Exact)
		}
		if pathMatch.SafeRegex != nil {
			return len(*pathMatch.SafeRegex)
		}
		if pathMatch.Prefix != nil {
			// special case: "/" prefix should have 0 count
			// as it matches all paths which equals to no path match
			if *pathMatch.Prefix == "/" {
				return 0
			}
			return len(*pathMatch.Prefix)
		}
	}
	return 0
}

func numberOfExactMatches(stringMatches []*ir.StringMatch) int {
	var cnt int
	for _, stringMatch := range stringMatches {
		if stringMatch != nil && stringMatch.Exact != nil {
			cnt++
		}
	}
	return cnt
}
