// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package gatewayapi

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/envoyproxy/gateway/internal/ir"
)

func TestPathMatchCount(t *testing.T) {
	cases := []struct {
		name     string
		match    *ir.StringMatch
		expected int
	}{
		{
			name:     "nil match returns 0",
			match:    nil,
			expected: 0,
		},
		{
			name:     "exact match returns length",
			match:    &ir.StringMatch{Exact: new("/foo/bar")},
			expected: 8,
		},
		{
			name:     "regex match returns length",
			match:    &ir.StringMatch{SafeRegex: new("/foo/.+")},
			expected: 7,
		},
		{
			name:     "prefix match returns length",
			match:    &ir.StringMatch{Prefix: new("/api")},
			expected: 4,
		},
		{
			name:     "root prefix returns 0",
			match:    &ir.StringMatch{Prefix: new("/")},
			expected: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, pathMatchCount(tc.match))
		})
	}
}

func TestNumberOfExactMatches(t *testing.T) {
	cases := []struct {
		name     string
		matches  []*ir.StringMatch
		expected int
	}{
		{
			name:     "nil slice returns 0",
			matches:  nil,
			expected: 0,
		},
		{
			name: "counts only exact matches",
			matches: []*ir.StringMatch{
				{Exact: new("val1")},
				{Prefix: new("val2")},
				{Exact: new("val3")},
			},
			expected: 2,
		},
		{
			name: "nil element skipped",
			matches: []*ir.StringMatch{
				nil,
				{Exact: new("val1")},
			},
			expected: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, numberOfExactMatches(tc.matches))
		})
	}
}

func TestXdsIRRoutesSort(t *testing.T) {
	cases := []struct {
		name          string
		routes        []*ir.HTTPRoute
		expectedOrder []string // route names in expected order after descending sort
	}{
		{
			name: "exact before regex before prefix",
			routes: []*ir.HTTPRoute{
				{Name: "prefix", PathMatch: &ir.StringMatch{Prefix: new("/foo")}},
				{Name: "exact", PathMatch: &ir.StringMatch{Exact: new("/foo")}},
				{Name: "regex", PathMatch: &ir.StringMatch{SafeRegex: new("/foo")}},
			},
			expectedOrder: []string{"exact", "regex", "prefix"},
		},
		{
			name: "longer path wins within same type",
			routes: []*ir.HTTPRoute{
				{Name: "short", PathMatch: &ir.StringMatch{Prefix: new("/a")}},
				{Name: "long", PathMatch: &ir.StringMatch{Prefix: new("/api/v1")}},
			},
			expectedOrder: []string{"long", "short"},
		},
		{
			name: "root prefix treated as zero length",
			routes: []*ir.HTTPRoute{
				{Name: "root", PathMatch: &ir.StringMatch{Prefix: new("/")}},
				{Name: "api", PathMatch: &ir.StringMatch{Prefix: new("/api")}},
			},
			expectedOrder: []string{"api", "root"},
		},
		{
			name: "more headers wins when path equal",
			routes: []*ir.HTTPRoute{
				{
					Name:      "one-header",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					HeaderMatches: []*ir.StringMatch{
						{Name: "h1", Exact: new("v1")},
					},
				},
				{
					Name:      "two-headers",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					HeaderMatches: []*ir.StringMatch{
						{Name: "h1", Exact: new("v1")},
						{Name: "h2", Exact: new("v2")},
					},
				},
			},
			expectedOrder: []string{"two-headers", "one-header"},
		},
		{
			name: "more exact header matches wins when header count equal",
			routes: []*ir.HTTPRoute{
				{
					Name:      "prefix-headers",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					HeaderMatches: []*ir.StringMatch{
						{Name: "h1", Prefix: new("v1")},
						{Name: "h2", Prefix: new("v2")},
					},
				},
				{
					Name:      "exact-headers",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					HeaderMatches: []*ir.StringMatch{
						{Name: "h1", Exact: new("v1")},
						{Name: "h2", Exact: new("v2")},
					},
				},
			},
			expectedOrder: []string{"exact-headers", "prefix-headers"},
		},
		{
			name: "more cookie matches wins when headers equal",
			routes: []*ir.HTTPRoute{
				{
					Name:      "no-cookies",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
				},
				{
					Name:      "with-cookies",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					CookieMatches: []*ir.StringMatch{
						{Name: "c1", Exact: new("v1")},
					},
				},
			},
			expectedOrder: []string{"with-cookies", "no-cookies"},
		},
		{
			name: "more query param matches wins when cookies equal",
			routes: []*ir.HTTPRoute{
				{
					Name:      "no-query",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
				},
				{
					Name:      "with-query",
					PathMatch: &ir.StringMatch{Prefix: new("/api")},
					QueryParamMatches: []*ir.StringMatch{
						{Name: "q1", Exact: new("v1")},
					},
				},
			},
			expectedOrder: []string{"with-query", "no-query"},
		},
		{
			name: "exact hostname wins over wildcard despite older path precedence",
			routes: []*ir.HTTPRoute{
				{
					Name:             "wildcard",
					Hostname:         "a.example.com",
					OriginalHostname: "*.example.com",
					PathMatch:        &ir.StringMatch{Prefix: new("/api/v1")},
				},
				{
					Name:             "exact",
					Hostname:         "a.example.com",
					OriginalHostname: "a.example.com",
					PathMatch:        &ir.StringMatch{Prefix: new("/api")},
				},
			},
			expectedOrder: []string{"exact", "wildcard"},
		},
		{
			name: "more specific wildcard wins over less specific wildcard",
			routes: []*ir.HTTPRoute{
				{
					Name:             "less-specific",
					Hostname:         "a.example.com",
					OriginalHostname: "*.com",
				},
				{
					Name:             "more-specific",
					Hostname:         "a.example.com",
					OriginalHostname: "*.example.com",
				},
			},
			expectedOrder: []string{"more-specific", "less-specific"},
		},
		{
			name: "routes with hostnames win over routes without hostnames",
			routes: []*ir.HTTPRoute{
				{
					Name:     "no-hostname",
					Hostname: "a.example.com",
				},
				{
					Name:             "wildcard",
					Hostname:         "a.example.com",
					OriginalHostname: "*.example.com",
				},
			},
			expectedOrder: []string{"wildcard", "no-hostname"},
		},
		{
			name: "exact hostname wins over wildcard across distinct resolved hostnames",
			// Ordering between routes resolving to distinct hostnames has no
			// functional effect (Envoy matches them against distinct virtual
			// hosts), but the comparator stays total by comparing hostname
			// specificity first.
			routes: []*ir.HTTPRoute{
				{
					Name:             "wildcard",
					Hostname:         "*.example.com",
					OriginalHostname: "*.example.com",
					PathMatch:        &ir.StringMatch{Exact: new("/foo")},
				},
				{
					Name:             "exact",
					Hostname:         "b.example.com",
					OriginalHostname: "b.example.com",
					PathMatch:        &ir.StringMatch{Prefix: new("/foo")},
				},
			},
			expectedOrder: []string{"exact", "wildcard"},
		},
		{
			name: "same hostname specificity falls back to path precedence",
			routes: []*ir.HTTPRoute{
				{
					Name:             "wildcard",
					Hostname:         "a.example.com",
					OriginalHostname: "*.example.com",
				},
				{
					Name:             "wildcard-with-path",
					Hostname:         "a.example.com",
					OriginalHostname: "*.example.com",
					PathMatch:        &ir.StringMatch{Exact: new("/foo")},
				},
			},
			expectedOrder: []string{"wildcard-with-path", "wildcard"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := XdsIRRoutes(tc.routes)
			sort.Stable(sort.Reverse(routes))

			gotOrder := make([]string, len(routes))
			for i, r := range routes {
				gotOrder[i] = r.Name
			}
			require.Equal(t, tc.expectedOrder, gotOrder)
		})
	}
}

func TestXdsTCPRoutesSort(t *testing.T) {
	cases := []struct {
		name          string
		routes        []*ir.TCPRoute
		expectedOrder []string // route names in expected order after descending sort
	}{
		{
			name: "exact hostname route sorts before wildcard hostname route",
			routes: []*ir.TCPRoute{
				{Name: "wildcard", OriginalHostnames: []string{"*.example.com"}},
				{Name: "exact", OriginalHostnames: []string{"a.example.com"}},
			},
			expectedOrder: []string{"exact", "wildcard"},
		},
		{
			name: "more specific wildcard hostname route sorts before less specific one",
			routes: []*ir.TCPRoute{
				{Name: "less-specific", OriginalHostnames: []string{"*.com"}},
				{Name: "more-specific", OriginalHostnames: []string{"*.example.com"}},
			},
			expectedOrder: []string{"more-specific", "less-specific"},
		},
		{
			name: "route with hostnames sorts before route without hostnames",
			routes: []*ir.TCPRoute{
				{Name: "no-hostnames"},
				{Name: "wildcard", OriginalHostnames: []string{"*.example.com"}},
			},
			expectedOrder: []string{"wildcard", "no-hostnames"},
		},
		{
			name: "most specific hostname wins across multiple hostnames",
			routes: []*ir.TCPRoute{
				{Name: "wildcard", OriginalHostnames: []string{"*.example.com", "*.dev.example.com"}},
				{Name: "exact", OriginalHostnames: []string{"a.example.com"}},
			},
			expectedOrder: []string{"exact", "wildcard"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := xdsTCPRoutes(tc.routes)
			sort.Stable(sort.Reverse(routes))

			gotOrder := make([]string, len(routes))
			for i, r := range routes {
				gotOrder[i] = r.Name
			}
			require.Equal(t, tc.expectedOrder, gotOrder)
		})
	}
}

func TestResolveTCPRouteSNIConflicts(t *testing.T) {
	sniRoute := func(name string, snis ...string) *ir.TCPRoute {
		return &ir.TCPRoute{
			Name: name,
			TLS: &ir.TLS{
				TLSInspectorConfig: &ir.TLSInspectorConfig{SNIs: snis},
			},
		}
	}

	cases := []struct {
		name           string
		routes         []*ir.TCPRoute
		expectedRoutes []string
		expectedSNIs   map[string][]string
	}{
		{
			name: "exact route takes over the SNI resolved from an older wildcard route",
			routes: []*ir.TCPRoute{
				sniRoute("exact", "abc.example.com"),
				sniRoute("wildcard", "abc.example.com"),
			},
			expectedRoutes: []string{"exact"},
		},
		{
			name: "more specific wildcard route takes over the SNI resolved from a less specific one",
			routes: []*ir.TCPRoute{
				sniRoute("more-specific", "*.example.com"),
				sniRoute("less-specific", "*.example.com"),
			},
			expectedRoutes: []string{"more-specific"},
		},
		{
			name: "routes with distinct SNIs are kept",
			routes: []*ir.TCPRoute{
				sniRoute("exact", "abc.example.com"),
				sniRoute("wildcard", "*.example.com"),
			},
			expectedRoutes: []string{"exact", "wildcard"},
		},
		{
			name: "more specific wildcard SNI survives an exact claim on another SNI",
			routes: []*ir.TCPRoute{
				sniRoute("exact", "abc.example.com"),
				sniRoute("wildcard", "*.dev.example.com"),
			},
			expectedRoutes: []string{"exact", "wildcard"},
		},
		{
			name: "only the covered SNIs are removed from a route with several SNIs",
			routes: []*ir.TCPRoute{
				sniRoute("exact", "abc.example.com"),
				sniRoute("wildcard", "abc.example.com", "*.example.com"),
			},
			expectedRoutes: []string{"exact", "wildcard"},
			expectedSNIs: map[string][]string{
				"wildcard": {"*.example.com"},
			},
		},
		{
			name: "routes without SNIs are kept",
			routes: []*ir.TCPRoute{
				{Name: "no-tls"},
				sniRoute("exact", "abc.example.com"),
			},
			expectedRoutes: []string{"no-tls", "exact"},
		},
		{
			name: "exact SNI is kept alongside an already claimed wildcard SNI",
			// The two filter chains have different match criteria (a wildcard
			// and an exact SNI), so they are not duplicates: Envoy resolves
			// them by most-specific match. This case guards against overzealous
			// claim widening.
			routes: []*ir.TCPRoute{
				sniRoute("wildcard", "*.example.com"),
				sniRoute("exact", "abc.example.com"),
			},
			expectedRoutes: []string{"wildcard", "exact"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listener := &ir.TCPListener{Routes: tc.routes}
			resolveTCPRouteSNIConflicts(listener)

			gotRoutes := make([]string, 0, len(listener.Routes))
			for _, r := range listener.Routes {
				gotRoutes = append(gotRoutes, r.Name)
			}
			require.Equal(t, tc.expectedRoutes, gotRoutes)

			for name, snis := range tc.expectedSNIs {
				var got []string
				for _, r := range listener.Routes {
					if r.Name == name && r.TLS != nil && r.TLS.TLSInspectorConfig != nil {
						got = r.TLS.TLSInspectorConfig.SNIs
					}
				}
				require.Equal(t, snis, got)
			}
		})
	}
}
