package main

import "net/url"

// placementURL is the part of a server's address TrustGuard places a call by: scheme, host, port and path.
// The user and password, the query and the fragment, which can hold credentials, are never sent; "" when
// the address names no host.
func placementURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
