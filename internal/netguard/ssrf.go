package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrPrivateOriginBlocked is returned when an Origin resolves to or targets
// a private, loopback, link-local/metadata, or unspecified IP range.
var ErrPrivateOriginBlocked = errors.New("private or metadata origin address blocked")

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsBlockedAddr returns true when addr is loopback, RFC1918/ULA private,
// link-local (including 169.254.169.254 metadata), CGNAT, multicast, or unspecified.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	return cgnatPrefix.Contains(addr)
}

// ValidatePublicOriginURL verifies that rawURL points to a public http/https endpoint.
func ValidatePublicOriginURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("origin_url must be a valid http or https URL")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("%w: forbidden host %s", ErrPrivateOriginBlocked, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedAddr(addr) {
			return fmt.Errorf("%w: %s", ErrPrivateOriginBlocked, addr)
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve origin host %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("origin host %s resolved to no addresses", host)
	}
	for _, addr := range addrs {
		if IsBlockedAddr(addr) {
			return fmt.Errorf("%w: %s (%s)", ErrPrivateOriginBlocked, host, addr)
		}
	}
	return nil
}

// NewOriginDialer returns a net.Dialer whose Control hook rejects private, loopback,
// metadata, and ULA socket targets at connect time when blockPrivate is true.
func NewOriginDialer(timeout, keepAlive time.Duration, blockPrivate bool) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control: func(network, address string, _ syscall.RawConn) error {
			if !blockPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if IsBlockedAddr(addr) {
				return fmt.Errorf("%w: %s", ErrPrivateOriginBlocked, addr)
			}
			return nil
		},
	}
}
