// Package scope implements target normalization, authorization scope and
// address policy. Nothing else in the scanner may contact a host that this
// package has not approved.
package scope

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Sentinel error types keep call sites explicit.
var (
	ErrCancelled = errors.New("scan cancelled")
	ErrBudget    = errors.New("request budget exhausted")
)

// ScopeError marks a scope, target or address-policy refusal.
type ScopeError struct{ Message string }

func (e *ScopeError) Error() string { return e.Message }

// ScopeErrorf builds a ScopeError.
func ScopeErrorf(format string, args ...any) error {
	return &ScopeError{Message: fmt.Sprintf(format, args...)}
}

// AuthorizationError marks a missing authorization attestation.
type AuthorizationError struct{ Message string }

func (e *AuthorizationError) Error() string { return e.Message }

var reservedNets = mustCIDRs(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"255.255.255.255/32", "2001:db8::/32",
)

func mustCIDRs(values ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			panic(err)
		}
		out = append(out, network)
	}
	return out
}

// IsAlwaysForbidden reports addresses that are never acceptable.
func IsAlwaysForbidden(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// IsPublic reports whether an address is globally routable and not reserved.
func IsPublic(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() {
		return false
	}
	for _, network := range reservedNets {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func validHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch == '-' || (ch >= '0' && ch <= '9') ||
				(ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return false
			}
		}
	}
	return true
}

// NormalizeTarget validates and canonicalizes a user-supplied target.
func NormalizeTarget(raw, defaultScheme string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("empty target")
	}
	for _, ch := range value {
		if ch < 0x20 || ch == 0x7f {
			return "", errors.New("target contains control characters")
		}
	}
	if strings.Contains(value, `\`) {
		return "", errors.New("backslashes are not allowed in targets")
	}
	if !strings.Contains(value, "://") {
		value = defaultScheme + "://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("invalid target: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("scheme must be http or https")
	}
	if parsed.User != nil {
		return "", errors.New("credentials in URLs are not supported; use a header option")
	}
	host := strings.TrimSuffix(parsed.Hostname(), ".")
	if host == "" {
		return "", errors.New("target must include a host")
	}
	var renderedHost string
	if ip := net.ParseIP(host); ip != nil {
		renderedHost = ip.String()
		if ip.To4() == nil {
			renderedHost = "[" + renderedHost + "]"
		}
	} else {
		if !validHostname(host) {
			return "", errors.New("invalid hostname")
		}
		renderedHost = strings.ToLower(host)
	}
	port := parsed.Port()
	if port != "" {
		var number int
		if _, err := fmt.Sscanf(port, "%d", &number); err != nil || number < 1 || number > 65535 {
			return "", errors.New("invalid port")
		}
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	var builder strings.Builder
	builder.WriteString(scheme)
	builder.WriteString("://")
	builder.WriteString(renderedHost)
	if port != "" && port != defaultPort {
		builder.WriteString(":")
		builder.WriteString(port)
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	builder.WriteString(path)
	if parsed.RawQuery != "" {
		builder.WriteString("?")
		builder.WriteString(parsed.RawQuery)
	}
	return builder.String(), nil
}

// Scope is the authorized testing boundary for one target.
type Scope struct {
	RawTarget        string
	TargetURL        string
	Host             string
	Scheme           string
	Port             int
	Authorized       bool
	AllowPrivate     bool
	OriginIP         string
	ScopeFile        string
	TargetKind       string
	AllowedHosts     []string
	AllowedWildcards []string
	AllowedIPs       []string
	AllowedNetworks  []*net.IPNet
	Limitations      []string
}

// HostAllowed reports whether the host is inside the declared scope.
func (s *Scope) HostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, allowed := range s.AllowedHosts {
		if host == allowed {
			return true
		}
	}
	for _, suffix := range s.AllowedWildcards {
		if host != suffix && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (s *Scope) addressAllowed(ip net.IP) bool {
	if IsAlwaysForbidden(ip) {
		return false
	}
	if !IsPublic(ip) && !s.AllowPrivate {
		return false
	}
	if len(s.AllowedIPs) > 0 || len(s.AllowedNetworks) > 0 {
		for _, allowed := range s.AllowedIPs {
			if parsed := net.ParseIP(allowed); parsed != nil && parsed.Equal(ip) {
				return true
			}
		}
		for _, network := range s.AllowedNetworks {
			if network.Contains(ip) {
				return true
			}
		}
		return false
	}
	return true
}

// ValidateResolution enforces the address policy for every resolved address.
func (s *Scope) ValidateResolution(addresses []string) ([]string, error) {
	seen := map[string]bool{}
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if address == "" || seen[address] {
			continue
		}
		seen[address] = true
		values = append(values, address)
	}
	if len(values) == 0 {
		return nil, ScopeErrorf("target did not resolve to any address")
	}
	for _, address := range values {
		ip := net.ParseIP(address)
		if ip == nil {
			return nil, ScopeErrorf("resolver returned an invalid address: %s", address)
		}
		if IsAlwaysForbidden(ip) {
			return nil, ScopeErrorf("refusing forbidden address %s (link-local/multicast/reserved)", address)
		}
		if !IsPublic(ip) && !s.AllowPrivate {
			return nil, ScopeErrorf("refusing non-public address %s; use --allow-private only for a local test fixture you own", address)
		}
		if !s.addressAllowed(ip) {
			return nil, ScopeErrorf("resolved address %s is outside the authorized IP/CIDR scope", address)
		}
	}
	return values, nil
}

// ValidateOriginIP checks an explicitly supplied origin address.
func (s *Scope) ValidateOriginIP(value string) (string, error) {
	if !s.Authorized {
		return "", ScopeErrorf("an explicit origin address requires --authorized")
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return "", ScopeErrorf("--origin-ip must be an IP address, not a hostname")
	}
	if IsAlwaysForbidden(ip) {
		return "", ScopeErrorf("refusing forbidden origin address %s", value)
	}
	if !IsPublic(ip) && !s.AllowPrivate {
		return "", ScopeErrorf("origin IP is non-public; use --allow-private only in an owned lab")
	}
	if !s.addressAllowed(ip) {
		return "", ScopeErrorf("origin IP is outside the authorized IP/CIDR scope")
	}
	return ip.String(), nil
}

// ToMap renders the scope for the JSON report.
func (s *Scope) ToMap() map[string]any {
	networks := make([]string, 0, len(s.AllowedNetworks))
	for _, network := range s.AllowedNetworks {
		networks = append(networks, network.String())
	}
	return map[string]any{
		"authorized_attestation": s.Authorized,
		"allow_private":          s.AllowPrivate,
		"normalized_target":      s.TargetURL,
		"host":                   s.Host,
		"target_kind":            s.TargetKind,
		"scheme":                 s.Scheme,
		"port":                   s.Port,
		"scope_file":             s.ScopeFile,
		"allowed_hosts":          s.AllowedHosts,
		"allowed_wildcards":      s.AllowedWildcards,
		"allowed_ips":            s.AllowedIPs,
		"allowed_networks":       networks,
		"origin_ip":              s.OriginIP,
		"limitations":            s.Limitations,
	}
}

type scopeEntries struct {
	hosts     []string
	wildcards []string
	ips       []string
	networks  []*net.IPNet
}

func parseScopeLine(line string) (string, string, error) {
	if index := strings.Index(line, "#"); index >= 0 {
		line = line[:index]
	}
	value := strings.TrimSpace(line)
	if value == "" {
		return "", "", ScopeErrorf("empty scope entry")
	}
	if strings.HasPrefix(value, "*.") {
		suffix := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value[2:]), "."))
		if suffix == "" || !validHostname(suffix) {
			return "", "", ScopeErrorf("invalid wildcard scope entry: %s", value)
		}
		return "wildcard", suffix, nil
	}
	if strings.Contains(value, "://") {
		normalized, err := NormalizeTarget(value, "https")
		if err != nil {
			return "", "", ScopeErrorf("invalid scope entry %q: %v", value, err)
		}
		parsed, _ := url.Parse(normalized)
		return "host", strings.ToLower(parsed.Hostname()), nil
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err == nil {
			return "network", network.String(), nil
		}
	}
	if ip := net.ParseIP(value); ip != nil {
		return "ip", ip.String(), nil
	}
	normalized, err := NormalizeTarget(value, "https")
	if err != nil {
		return "", "", ScopeErrorf("invalid scope entry %q: %v", value, err)
	}
	parsed, _ := url.Parse(normalized)
	host := strings.ToLower(parsed.Hostname())
	if !validHostname(host) {
		return "", "", ScopeErrorf("invalid scope host: %s", host)
	}
	return "host", host, nil
}

// LoadScopeFile reads hosts, wildcards, IPs and CIDRs from a file.
func LoadScopeFile(path string) (*scopeEntries, error) {
	handle, err := os.Open(path)
	if err != nil {
		return nil, ScopeErrorf("cannot read scope file: %v", err)
	}
	defer handle.Close()
	entries := &scopeEntries{}
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kind, value, err := parseScopeLine(line)
		if err != nil {
			return nil, err
		}
		switch kind {
		case "host":
			entries.hosts = appendUnique(entries.hosts, value)
		case "wildcard":
			entries.wildcards = appendUnique(entries.wildcards, value)
		case "ip":
			entries.ips = appendUnique(entries.ips, value)
		case "network":
			_, network, _ := net.ParseCIDR(value)
			entries.networks = append(entries.networks, network)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, ScopeErrorf("cannot read scope file: %v", err)
	}
	if len(entries.hosts) == 0 && len(entries.wildcards) == 0 &&
		len(entries.ips) == 0 && len(entries.networks) == 0 {
		return nil, ScopeErrorf("scope file contains no usable entries")
	}
	return entries, nil
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// BuildScope validates a target and constructs the authorized boundary.
func BuildScope(rawTarget, scopeFile string, authorized, allowPrivate bool, originIP string) (*Scope, error) {
	targetURL, err := NormalizeTarget(rawTarget, "https")
	if err != nil {
		return nil, err
	}
	parsed, _ := url.Parse(targetURL)
	host := parsed.Hostname()
	port := 443
	if parsed.Scheme == "http" {
		port = 80
	}
	if parsed.Port() != "" {
		fmt.Sscanf(parsed.Port(), "%d", &port)
	}
	scope := &Scope{
		RawTarget:    rawTarget,
		TargetURL:    targetURL,
		Host:         host,
		Scheme:       parsed.Scheme,
		Port:         port,
		Authorized:   authorized,
		AllowPrivate: allowPrivate,
		ScopeFile:    scopeFile,
		TargetKind:   InferTargetKind(host),
		AllowedHosts: []string{strings.ToLower(host)},
	}
	if scopeFile != "" {
		entries, err := LoadScopeFile(scopeFile)
		if err != nil {
			return nil, err
		}
		scope.AllowedHosts = entries.hosts
		scope.AllowedWildcards = entries.wildcards
		scope.AllowedIPs = entries.ips
		scope.AllowedNetworks = entries.networks
	}
	if !scope.HostAllowed(host) && len(scope.AllowedIPs) == 0 && len(scope.AllowedNetworks) == 0 {
		return nil, ScopeErrorf("target host %q is not in the authorized scope file", host)
	}
	if (len(scope.AllowedIPs) > 0 || len(scope.AllowedNetworks) > 0) && !scope.HostAllowed(host) {
		if net.ParseIP(host) == nil {
			scope.Limitations = append(scope.Limitations,
				"scope file has no hostname entry for this target; authorization relies on resolved-address CIDR checks")
		}
	}
	if originIP != "" {
		validated, err := scope.ValidateOriginIP(originIP)
		if err != nil {
			return nil, err
		}
		scope.OriginIP = validated
	}
	if !authorized {
		scope.Limitations = append(scope.Limitations,
			"no authorization attestation supplied; only passive/default discovery is permitted")
	}
	return scope, nil
}

// InferTargetKind reports "ip" or "domain".
func InferTargetKind(host string) string {
	if net.ParseIP(host) != nil {
		return "ip"
	}
	return "domain"
}

// ResolveHost performs bounded system resolution.
func ResolveHost(host string) []string {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	addresses, err := net.LookupHost(host)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if !seen[address] {
			seen[address] = true
			out = append(out, address)
		}
	}
	return out
}

// Limiter is a token-bucket rate limiter with a bounded burst.
type Limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	tokens  float64
	updated time.Time
}

// NewLimiter builds a limiter for the given requests per second.
func NewLimiter(rate float64) *Limiter {
	if rate < 0.1 {
		rate = 0.1
	}
	burst := math.Ceil(rate)
	if burst < 1 {
		burst = 1
	}
	return &Limiter{rate: rate, burst: burst, tokens: burst, updated: time.Now()}
}

// Burst reports the configured burst size.
func (l *Limiter) Burst() float64 { return l.burst }

// Acquire blocks until one request token is available or the context ends.
func (l *Limiter) Acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ErrCancelled
	default:
	}
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.updated).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		l.updated = now
		l.tokens = math.Min(l.burst, l.tokens+elapsed*l.rate)
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		wait := (1.0 - l.tokens) / l.rate
		l.mu.Unlock()
		timer := time.NewTimer(time.Duration(wait * float64(time.Second)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrCancelled
		case <-timer.C:
		}
	}
}
