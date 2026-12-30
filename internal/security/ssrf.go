package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// IsRestrictedIP returns true for loopback, unspecified, and link-local / cloud metadata IPs
// (127.0.0.0/8, ::1, 0.0.0.0/8, 169.254.0.0/16, fe80::/10).
// Regular RFC1918 LAN IPs (e.g. 192.168.1.1, 10.0.0.5) are allowed for homelab services.
func IsRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast()
}

// SafeDialContext resolves hostnames first and refuses to connect to loopback, link-local,
// or cloud-metadata IPs unless allowExplicitRestricted is true (e.g., when a secret's
// allowed_origins explicitly names 127.0.0.1 / localhost). This prevents DNS rebinding SSRF (A-5 / H-6).
func SafeDialContext(timeout time.Duration, allowExplicitRestricted bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}

		// Direct IP literal
		if ip := net.ParseIP(host); ip != nil {
			if !allowExplicitRestricted && IsRestrictedIP(ip) {
				return nil, fmt.Errorf("SSRF protection: blocked connection to restricted IP %s", ip.String())
			}
			return dialer.DialContext(ctx, network, addr)
		}

		// Resolve DNS and validate every returned IP before dialing the validated IP directly.
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, errors.New("DNS lookup returned no IP addresses")
		}

		var lastErr error
		for _, ipAddr := range ips {
			if !allowExplicitRestricted && IsRestrictedIP(ipAddr.IP) {
				return nil, fmt.Errorf("SSRF protection: hostname %q resolved to restricted IP %s", host, ipAddr.IP.String())
			}
			target := net.JoinHostPort(ipAddr.IP.String(), port)
			conn, err := dialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("failed to connect to %s", addr)
	}
}

// OriginExplicitlyTargetsRestricted checks if a host string explicitly targets loopback/localhost.
func OriginExplicitlyTargetsRestricted(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsRestrictedIP(ip)
	}
	return false
}
