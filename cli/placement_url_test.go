package main

import "testing"

func TestPlacementURLKeepsTheEscapedRouteOnly(t *testing.T) {
	const want = "https://fixture.invalid/a%2Fb/mcp"
	const input = "https://fixture-user:sample@fixture.invalid/a%2Fb/mcp?fixture=sample#fragment"
	if got := placementURL(input); got != want {
		t.Fatalf("expected the escaped route without private URL components")
	}
}
