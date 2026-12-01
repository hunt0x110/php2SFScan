// Package httpx is the only network client. It pins DNS answers, enforces the
// request budget and rate limit, refuses cross-origin redirects and redacts
// credentials before anything reaches the report.
package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
	"github.com/hunt0x110/php2sfscan/go/internal/scope"
)

// SensitiveHeaders are always redacted in reports.
var SensitiveHeaders = map[string]bool{
	"authorization": true, "cookie": true, "proxy-authorization": true,
	"set-cookie": true, "x-api-key": true,
}

var redactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|session)(\s*[=:]\s*)([^&\s"'<>]{1,200})`),
	regexp.MustCompile(`(?i)(authorization|bearer)(\s*[:=]\s*)([^\s"'<>]{1,200})`),
}

// RedactHeaders masks sensitive header values.
func RedactHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		if SensitiveHeaders[strings.ToLower(key)] {
			out[key] = "<redacted>"
			continue
		}
		out[key] = value
	}
	return out
}

// RedactText masks credential-shaped substrings and caps the length.
func RedactText(value string, limit int) string {
	if len(value) > limit {
		value = value[:limit]
	}
	for _, pattern := range redactPatterns {
		value = pattern.ReplaceAllStringFunc(value, func(match string) string {
			parts := pattern.FindStringSubmatch(match)
			if len(parts) < 4 {
				return match
			}
			return parts[1] + parts[2] + "<redacted>"
		})
	}
	return value
}

// RedactURLCredentials removes userinfo from a URL.
func RedactURLCredentials(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return "<redacted-url>"
	}
	if parsed.User == nil {
		return value
	}
	host := parsed.Hostname()
	if port := parsed.Port(); port != "" {
		host += ":" + port
	}
	parsed.User = url.User("<redacted>")
	parsed.Host = host
	return parsed.String()
}

// Result is one HTTP exchange.
type Result struct {
	StatusCode *int
	Reason     string
	Headers    map[string]string
	Body       []byte
	Err        string
	ErrKind    string
	Elapsed    float64
	BytesSent  int
	URL        string
	Method     string
	Redirects  []string
	Truncated  bool
}

// Text decodes the body for inspection.
func (r *Result) Text() string { return string(r.Body) }

// Header returns a case-insensitive header value.
func (r *Result) Header(name string) string {
	target := strings.ToLower(name)
	for key, value := range r.Headers {
		if strings.ToLower(key) == target {
			return value
		}
	}
	return ""
}

// ToMap renders the exchange for the report.
func (r *Result) ToMap(includeExcerpt bool) map[string]any {
	headers := RedactHeaders(r.Headers)
	if location, ok := headers["Location"]; ok {
		headers["Location"] = RedactURLCredentials(location)
	}
	redirects := make([]string, 0, len(r.Redirects))
	for _, item := range r.Redirects {
		redirects = append(redirects, RedactURLCredentials(item))
	}
	data := map[string]any{
		"url":         RedactURLCredentials(r.URL),
		"method":      r.Method,
		"status_code": r.StatusCode,
		"reason":      r.Reason,
		"headers":     headers,
		"body_bytes":  len(r.Body),
		"truncated":   r.Truncated,
		"error":       nilIfEmpty(r.Err),
		"error_kind":  nilIfEmpty(r.ErrKind),
		"elapsed":     round3(r.Elapsed),
		"bytes_sent":  r.BytesSent,
		"redirects":   redirects,
		"final_url":   RedactURLCredentials(r.URL),
	}
	if includeExcerpt {
		data["body_excerpt"] = RedactText(r.Text(), 2048)
	}
	return data
}

func nilIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func round3(value float64) float64 {
	return float64(int64(value*1000+0.5)) / 1000
}

// Client is a bounded, pinned HTTP client.
type Client struct {
	Timeout        time.Duration
	ConnectTimeout time.Duration
	VerifySSL      bool
	MaxRequests    int
	MaxRetries     int
	MaxBytes       int
	UserAgent      string
	Pins           map[string]string
	Limiter        *scope.Limiter
	ValidateURL    func(string) error
	Stats          model.RequestStats

	httpClient *http.Client
	mu         sync.Mutex
}

// NewClient builds a client with keep-alive enabled.
func NewClient(timeout, connectTimeout time.Duration, verifySSL bool, rate float64,
	maxRequests, maxRetries, maxBytes int, pins map[string]string, limiter *scope.Limiter) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if connectTimeout <= 0 || connectTimeout > timeout {
		connectTimeout = timeout
	}
	if maxRequests < 1 {
		maxRequests = 1
	}
	if maxRetries < 0 || maxRetries > 3 {
		maxRetries = 1
	}
	if maxBytes < 1024 {
		maxBytes = 1024
	}
	if limiter == nil {
		limiter = scope.NewLimiter(rate)
	}
	client := &Client{
		Timeout:        timeout,
		ConnectTimeout: connectTimeout,
		VerifySSL:      verifySSL,
		MaxRequests:    maxRequests,
		MaxRetries:     maxRetries,
		MaxBytes:       maxBytes,
		UserAgent:      "php2SFScan/2.1 (authorized-security-assessment)",
		Pins:           pins,
		Limiter:        limiter,
		Stats:          model.RequestStats{},
	}
	dialer := &net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			target := strings.ToLower(host)
			if pin, ok := client.Pins[target]; ok && pin != "" {
				target = pin
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(target, port))
		},
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !verifySSL}, //nolint:gosec // lab flag
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     15 * time.Second,
		DisableCompression:  true,
		TLSHandshakeTimeout: connectTimeout,
	}
	client.httpClient = &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client
}

// CloseIdleConnections releases pooled sockets.
func (c *Client) CloseIdleConnections() {
	if transport, ok := c.httpClient.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func (c *Client) consumeBudget() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Stats.Attempts >= c.MaxRequests {
		c.Stats.BudgetExceeded = true
		return scope.ErrBudget
	}
	c.Stats.Attempts++
	return nil
}

func (c *Client) addStats(update func(stats *model.RequestStats)) {
	c.mu.Lock()
	update(&c.Stats)
	c.mu.Unlock()
}

// Request performs one bounded exchange, following same-origin redirects when asked.
func (c *Client) Request(ctx context.Context, targetURL, method string, headers map[string]string,
	body []byte, followRedirects bool, maxRedirects int) *Result {
	method = strings.ToUpper(method)
	retryable := method == "GET" || method == "HEAD" || method == "OPTIONS"
	attempts := 1
	if retryable {
		attempts = c.MaxRetries + 1
	}
	var result *Result
	for attempt := 0; attempt < attempts; attempt++ {
		result = c.requestOnce(ctx, targetURL, method, headers, body, followRedirects, maxRedirects)
		if result.Err == "" {
			return result
		}
		if result.ErrKind != "timeout" && result.ErrKind != "connection" {
			break
		}
		if attempt+1 >= attempts {
			break
		}
		select {
		case <-ctx.Done():
			return result
		case <-time.After(time.Duration(250*(attempt+1)) * time.Millisecond):
		}
	}
	return result
}

func (c *Client) requestOnce(ctx context.Context, targetURL, method string, headers map[string]string,
	body []byte, followRedirects bool, maxRedirects int) *Result {
	started := time.Now()
	current := targetURL
	redirects := []string{}
	bytesSent := 0
	var original *url.URL

	for {
		parsed, err := url.Parse(current)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return c.errorResult(current, method, headers, "scope validation failed: unsupported URL", "scope", started, bytesSent, redirects)
		}
		if c.ValidateURL != nil {
			if err := c.ValidateURL(current); err != nil {
				return c.errorResult(current, method, headers, "scope validation failed: "+err.Error(), "scope", started, bytesSent, redirects)
			}
		}
		if original == nil {
			clone := *parsed
			original = &clone
			if original.Port() == "" {
				port := "80"
				if original.Scheme == "https" {
					port = "443"
				}
				original.Host = net.JoinHostPort(original.Hostname(), port)
			}
		}
		if err := c.Limiter.Acquire(ctx); err != nil {
			return c.errorResult(current, method, headers, "scan cancelled", "cancel", started, bytesSent, redirects)
		}
		if err := c.consumeBudget(); err != nil {
			return c.errorResult(current, method, headers, "request budget exhausted", "budget", started, bytesSent, redirects)
		}

		requestCtx, cancel := context.WithTimeout(ctx, c.Timeout)
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		request, err := http.NewRequestWithContext(requestCtx, method, current, bodyReader)
		if body != nil {
			// Match the Python build: send a Content-Length instead of chunked encoding.
			request.ContentLength = int64(len(body))
		}
		if err != nil {
			cancel()
			return c.errorResult(current, method, headers, "invalid request: "+err.Error(), "protocol", started, bytesSent, redirects)
		}
		for key, value := range headers {
			lower := strings.ToLower(key)
			if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
				continue
			}
			request.Header.Set(key, value)
		}
		request.Header.Set("User-Agent", c.UserAgent)
		if request.Header.Get("Accept") == "" {
			request.Header.Set("Accept", "*/*")
		}

		response, err := c.httpClient.Do(request)
		if err != nil {
			cancel()
			kind, message := classifyError(err)
			c.addStats(func(stats *model.RequestStats) { stats.Failures++ })
			return c.errorResult(current, method, headers, message, kind, started, bytesSent, redirects)
		}
		limited := io.LimitReader(response.Body, int64(c.MaxBytes)+1)
		data, readErr := io.ReadAll(limited)
		response.Body.Close()
		cancel()
		if readErr != nil {
			c.addStats(func(stats *model.RequestStats) { stats.Failures++ })
			kind, message := classifyError(readErr)
			return c.errorResult(current, method, headers, message, kind, started, bytesSent, redirects)
		}
		truncated := len(data) > c.MaxBytes
		if truncated {
			data = data[:c.MaxBytes]
		}
		if body != nil {
			bytesSent += len(body)
		}
		status := response.StatusCode
		responseHeaders := map[string]string{}
		for key, values := range response.Header {
			if len(values) > 0 {
				responseHeaders[key] = values[0]
			}
		}
		c.addStats(func(stats *model.RequestStats) {
			stats.Responses++
			if body != nil {
				stats.BytesSent += len(body)
			}
			stats.BytesReceived += len(data)
		})
		result := &Result{
			StatusCode: &status,
			Reason:     response.Status,
			Headers:    responseHeaders,
			Body:       data,
			Elapsed:    time.Since(started).Seconds(),
			BytesSent:  bytesSent,
			URL:        current,
			Method:     method,
			Redirects:  append([]string{}, redirects...),
			Truncated:  truncated,
		}
		if !followRedirects || (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
			return result
		}
		location := strings.TrimSpace(result.Header("Location"))
		if location == "" {
			return c.redirectFailure(result, "redirect response is missing a Location header")
		}
		if len(redirects) >= maxRedirects {
			return c.redirectFailure(result, fmt.Sprintf("too many redirects (limit %d)", maxRedirects))
		}
		next, err := resolveRedirect(current, location)
		if err != nil {
			return c.redirectFailure(result, "malformed redirect destination: "+err.Error())
		}
		nextPort := next.Port()
		if nextPort == "" {
			nextPort = "80"
			if next.Scheme == "https" {
				nextPort = "443"
			}
		}
		originalPort := original.Port()
		if next.Scheme != original.Scheme {
			return c.redirectFailure(result, "redirect scheme change refused")
		}
		if !strings.EqualFold(next.Hostname(), original.Hostname()) {
			return c.redirectFailure(result, "cross-host redirect refused")
		}
		if nextPort != originalPort {
			return c.redirectFailure(result, "redirect port change refused")
		}
		if next.String() == current || containsString(redirects, next.String()) {
			return c.redirectFailure(result, "redirect loop detected")
		}
		redirects = append(redirects, next.String())
		current = next.String()
		if status == 301 || status == 302 || status == 303 {
			method = "GET"
			body = nil
		}
	}
}

func resolveRedirect(base, location string) (*url.URL, error) {
	for _, ch := range location {
		if ch < 0x20 || ch == ' ' {
			return nil, errors.New("malformed redirect Location header")
		}
	}
	reference, err := url.Parse(location)
	if err != nil {
		return nil, err
	}
	if reference.Scheme != "" && reference.Scheme != "http" && reference.Scheme != "https" {
		return nil, errors.New("unsupported redirect scheme")
	}
	if reference.User != nil {
		return nil, errors.New("redirect destination contains credentials")
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	next := baseURL.ResolveReference(reference)
	if next.Scheme != "http" && next.Scheme != "https" {
		return nil, errors.New("unsupported redirect destination")
	}
	if next.Hostname() == "" {
		return nil, errors.New("hostless redirect destination")
	}
	return next, nil
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func (c *Client) redirectFailure(result *Result, message string) *Result {
	c.addStats(func(stats *model.RequestStats) { stats.RedirectsRefused++ })
	result.Err = message
	result.ErrKind = "redirect"
	return result
}

func (c *Client) errorResult(targetURL, method string, headers map[string]string, message, kind string,
	started time.Time, bytesSent int, redirects []string) *Result {
	return &Result{
		Err:       message,
		ErrKind:   kind,
		Elapsed:   time.Since(started).Seconds(),
		BytesSent: bytesSent,
		URL:       targetURL,
		Method:    method,
		Redirects: append([]string{}, redirects...),
	}
}

func classifyError(err error) (string, string) {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout", "request timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns", "DNS resolution failed: " + dnsErr.Error()
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostnameError) || errors.As(err, &invalidCert) {
		return "tls", "TLS error: " + err.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", "request timed out"
	}
	var recordHeader tls.RecordHeaderError
	if errors.As(err, &recordHeader) {
		return "tls", "TLS handshake failed: " + err.Error()
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "connection reset") || strings.Contains(message, "connection refused") ||
		strings.Contains(message, "no route to host") || strings.Contains(message, "broken pipe") {
		return "connection", "connection error: " + err.Error()
	}
	return "protocol", "HTTP protocol error: " + err.Error()
}

// FetchTLSInfo collects certificate metadata for an HTTPS target.
func FetchTLSInfo(host string, port int, connectIP string, timeout time.Duration, verifySSL bool) *model.TLSInfo {
	info := &model.TLSInfo{
		Host:      host,
		Port:      port,
		Subject:   map[string]string{},
		Issuer:    map[string]string{},
		SAN:       []string{},
		CheckedAt: model.Now(),
	}
	target := host
	if connectIP != "" {
		target = connectIP
	}
	dialer := &net.Dialer{Timeout: timeout}
	config := &tls.Config{ServerName: host, InsecureSkipVerify: !verifySSL} //nolint:gosec // lab flag
	connection, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(target, fmt.Sprintf("%d", port)), config)
	if err != nil {
		message := describeTLSError(err, timeout)
		info.Error = &message
		return info
	}
	defer connection.Close()
	state := connection.ConnectionState()
	version := tlsVersionName(state.Version)
	cipher := tls.CipherSuiteName(state.CipherSuite)
	info.Version = &version
	info.Cipher = &cipher
	if len(state.PeerCertificates) > 0 {
		certificate := state.PeerCertificates[0]
		if name := certificate.Subject.CommonName; name != "" {
			info.Subject["commonName"] = name
		}
		if len(certificate.Subject.Organization) > 0 {
			info.Subject["organizationName"] = certificate.Subject.Organization[0]
		}
		if name := certificate.Issuer.CommonName; name != "" {
			info.Issuer["commonName"] = name
		}
		if len(certificate.Issuer.Organization) > 0 {
			info.Issuer["organizationName"] = certificate.Issuer.Organization[0]
		}
		info.SAN = append(info.SAN, certificate.DNSNames...)
		for _, ip := range certificate.IPAddresses {
			info.SAN = append(info.SAN, ip.String())
		}
		notBefore := certificate.NotBefore.UTC().Format(time.RFC3339)
		notAfter := certificate.NotAfter.UTC().Format(time.RFC3339)
		serial := certificate.SerialNumber.String()
		info.NotBefore = &notBefore
		info.NotAfter = &notAfter
		info.Serial = &serial
		info.MetadataComplete = true
	}
	return info
}

func describeTLSError(err error, timeout time.Duration) string {
	var verification x509.UnknownAuthorityError
	if errors.As(err, &verification) {
		return "TLS certificate verification failed: " + err.Error()
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return "TLS certificate verification failed: " + err.Error()
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		return "TLS certificate verification failed: " + err.Error()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Sprintf("TLS connection timed out after %gs", timeout.Seconds())
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "TLS DNS resolution failed: " + dnsErr.Error()
	}
	return "TLS handshake failed: " + err.Error()
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return "unknown"
	}
}
