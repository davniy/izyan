package harness

import (
	"archive/zip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	distUnparseableURL       = "<unparseable URL>"
	distDefaultMaxBytes      = int64(8) << 30
	distAuthDrainBytes       = int64(64) << 10
	distDefaultTimeout       = time.Hour
	distCredentialCauseColon = "username contains a colon"
	distCredentialCauseCtrl  = "control character in NEXUS_USERNAME or NEXUS_PASSWORD"
	distCredentialCauseH2Dbg = "HTTP/2 header debugging is enabled in GODEBUG"
)

var distGODEBUGAtInit = os.Getenv("GODEBUG")

var (
	// ErrDistributionNotAllowed indicates the archive was not found locally
	// and network downloading is disabled (--download-inputs not set).
	ErrDistributionNotAllowed = errors.New("distribution download not permitted; pass --download-inputs")
	// ErrDistributionUnavailable indicates the archive could not be obtained.
	ErrDistributionUnavailable = errors.New("distribution unavailable")

	errDistRedirectDenied = errors.New("redirect_denied")
)

// DistributionAttempt records one local or remote probe performed by DistributionAcquirer.
type DistributionAttempt struct {
	Location string `json:"location"`
	Result   string `json:"result"`
}

// DistributionAcquirer locates a distribution ZIP locally (in Dir or its
// immediate subdirectories) or optionally downloads it over HTTPS with
// reactive same-origin Basic Auth (NEXUS_USERNAME / NEXUS_PASSWORD).
type DistributionAcquirer struct {
	Dir          string        // --distributions-dir
	Download     bool          // --download-inputs
	AllowedHosts []string      // optional host[:port] allowlist; defaults to the initial URL's host
	MaxBytes     int64         // defaults to 8 GiB
	Timeout      time.Duration // defaults to 1 hour
	Client       *http.Client  // optional custom transport/TLS; deadline comes from Timeout

	mu       sync.Mutex
	acquired map[string]string
	owners   map[string]string
}

// Acquire returns a local path to a validated ZIP archive, the list of probed
// locations, and an error when unavailable. Callers in the triage pipeline
// should treat acquisition failures as non-fatal limitations and fall back to
// source-only analysis.
func (a *DistributionAcquirer) Acquire(ctx context.Context, rawURL string) (string, []DistributionAttempt, error) {
	var tried []DistributionAttempt
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		tried = append(tried, DistributionAttempt{Location: distUnparseableURL, Result: "invalid_url_path"})
		return "", tried, fmt.Errorf("%w: invalid_url_path", ErrDistributionUnavailable)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		tried = append(tried, DistributionAttempt{Location: distSafeURL(rawURL), Result: "invalid"})
		return "", tried, fmt.Errorf("%w: invalid", ErrDistributionUnavailable)
	}
	base := ""
	if u.Path != "" {
		base = path.Base(u.Path)
	}
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "/\\\x00") {
		tried = append(tried, DistributionAttempt{Location: distSafeURL(rawURL), Result: "invalid_url_path"})
		return "", tried, fmt.Errorf("%w: invalid_url_path", ErrDistributionUnavailable)
	}

	if cached, ok := a.cachedPath(rawURL); ok {
		tried = append(tried, DistributionAttempt{Location: cached, Result: "found"})
		return cached, tried, nil
	}

	dir := strings.TrimSpace(a.Dir)
	if dir != "" {
		matches := distLocalMatches(dir, base)
		switch len(matches) {
		case 1:
			match := matches[0]
			if owner, ok := a.ownerOf(match); ok && owner != rawURL {
				tried = append(tried, DistributionAttempt{Location: match, Result: "basename_conflict"})
				return "", tried, fmt.Errorf("%w: basename_conflict: %s", ErrDistributionUnavailable, match)
			}
			if validateDistributionZIP(match) {
				a.remember(rawURL, match)
				tried = append(tried, DistributionAttempt{Location: match, Result: "found"})
				return match, tried, nil
			}
			tried = append(tried, DistributionAttempt{Location: match, Result: "invalid"})
		case 0:
			tried = append(tried, DistributionAttempt{Location: filepath.Join(dir, base), Result: "not_found"})
		default:
			for _, m := range matches {
				tried = append(tried, DistributionAttempt{Location: m, Result: "ambiguous_local_file"})
			}
			return "", tried, fmt.Errorf("%w: ambiguous_local_file: %s", ErrDistributionUnavailable, strings.Join(matches, ", "))
		}
	} else {
		tried = append(tried, DistributionAttempt{Location: base, Result: "not_found"})
	}

	if !a.Download {
		return "", tried, ErrDistributionNotAllowed
	}

	location := distSafeURL(rawURL)
	scheme, ok := distASCIILower(u.Scheme)
	if !ok || scheme != "https" {
		tried = append(tried, DistributionAttempt{Location: location, Result: "http_scheme_denied"})
		return "", tried, fmt.Errorf("%w: http_scheme_denied", ErrDistributionUnavailable)
	}
	allowed := a.effectiveAllowedHosts(u)
	if !distHostAllowed(u, allowed) {
		tried = append(tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", tried, fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	}
	if dir == "" {
		tried = append(tried, DistributionAttempt{Location: location, Result: "no_target_dir"})
		return "", tried, fmt.Errorf("%w: --distributions-dir is required for --download-inputs", ErrDistributionUnavailable)
	}
	dest := filepath.Join(dir, base)
	if owner, ok := a.ownerOf(dest); ok && owner != rawURL {
		tried = append(tried, DistributionAttempt{Location: dest, Result: "basename_conflict"})
		return "", tried, fmt.Errorf("%w: basename_conflict: %s", ErrDistributionUnavailable, dest)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		tried = append(tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", tried, fmt.Errorf("%w: create dir: %w", ErrDistributionUnavailable, err)
	}
	return a.download(ctx, u, rawURL, location, dir, dest, allowed, &tried)
}

func (a *DistributionAcquirer) effectiveAllowedHosts(u *url.URL) []string {
	if len(a.AllowedHosts) > 0 {
		return a.AllowedHosts
	}
	if u != nil && strings.TrimSpace(u.Host) != "" {
		return []string{u.Host}
	}
	return nil
}

func (a *DistributionAcquirer) download(
	ctx context.Context,
	link *url.URL,
	rawURL, location, dir, dest string,
	allowed []string,
	tried *[]DistributionAttempt,
) (string, []DistributionAttempt, error) {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = distDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := a.httpClient()
	var retryClient *http.Client
	deniedRedirect := ""
	credentialedOrigin := ""
	carriedAuth := false
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		req.Header.Del("Referer")
		req.URL.User = nil
		if credentialedOrigin != "" && distOrigin(req.URL) != credentialedOrigin {
			req.Header.Del("Authorization")
		}
		scheme, ok := distASCIILower(req.URL.Scheme)
		if len(via) >= 10 || !ok || scheme != "https" || !distHostAllowed(req.URL, allowed) {
			deniedRedirect = distSafeURL(req.URL.String())
			return errDistRedirectDenied
		}
		if req.Header.Get("Authorization") != "" {
			req.Close = true
		}
		carriedAuth = req.Header.Get("Authorization") != ""
		return nil
	}

	targetURL := rawURL
	basicUser, basicPass := "", ""
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			*tried = append(*tried, DistributionAttempt{Location: location, Result: "invalid"})
			return "", *tried, fmt.Errorf("%w: invalid", ErrDistributionUnavailable)
		}
		req.URL.User = nil
		if basicUser != "" {
			req.SetBasicAuth(basicUser, basicPass)
			req.Close = true
		}
		carriedAuth = req.Header.Get("Authorization") != ""
		active := client
		if basicUser != "" {
			active = retryClient
		}
		resp, err := active.Do(req)
		if err != nil {
			if errors.Is(err, errDistRedirectDenied) {
				denied := deniedRedirect
				if denied == "" || basicUser != "" {
					denied = location
				}
				*tried = append(*tried, DistributionAttempt{Location: denied, Result: "redirect_denied"})
				return "", *tried, fmt.Errorf("%w: redirect_denied", ErrDistributionUnavailable)
			}
			result := "network_error"
			if distIsTimeout(err) {
				result = "timeout"
			}
			*tried = append(*tried, DistributionAttempt{Location: location, Result: result})
			return "", *tried, fmt.Errorf("%w: %s", ErrDistributionUnavailable, result)
		}

		if basicUser == "" {
			plan, ok := distBasicRetry(link, resp)
			if plan.Unusable != "" {
				_ = resp.Body.Close()
				*tried = append(*tried, DistributionAttempt{Location: location, Result: "credentials_unusable"})
				return "", *tried, fmt.Errorf("%w: credentials_unusable: %s", ErrDistributionUnavailable, plan.Unusable)
			}
			if ok {
				retry, cause := distRetryClient(client)
				if cause != "" {
					_ = resp.Body.Close()
					*tried = append(*tried, DistributionAttempt{Location: location, Result: "credentials_unusable"})
					return "", *tried, fmt.Errorf("%w: credentials_unusable: %s", ErrDistributionUnavailable, cause)
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, distAuthDrainBytes))
				_ = resp.Body.Close()
				retry.CheckRedirect = client.CheckRedirect
				retryClient = retry
				targetURL = plan.URL.String()
				basicUser, basicPass = plan.Username, plan.Password
				credentialedOrigin = distOrigin(link)
				continue
			}
		}

		withCredentials := false
		if resp.StatusCode == http.StatusUnauthorized && basicUser != "" {
			withCredentials = carriedAuth
			if resp.Request != nil {
				withCredentials = resp.Request.Header.Get("Authorization") != ""
			}
		}
		saved, err := a.storeDownload(rawURL, location, dir, dest, withCredentials, resp, tried)
		return saved, *tried, err
	}
}

func (a *DistributionAcquirer) storeDownload(
	rawURL, location, dir, dest string,
	withCredentials bool,
	resp *http.Response,
	tried *[]DistributionAttempt,
) (string, error) {
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		result := "access_denied"
		if withCredentials {
			result = "credentials_rejected"
		}
		*tried = append(*tried, DistributionAttempt{Location: location, Result: result})
		return "", fmt.Errorf("%w: %s", ErrDistributionUnavailable, result)
	case http.StatusForbidden:
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	case http.StatusNotFound:
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "http_404"})
		return "", fmt.Errorf("%w: http_404", ErrDistributionUnavailable)
	default:
		result := fmt.Sprintf("http_%d", resp.StatusCode)
		*tried = append(*tried, DistributionAttempt{Location: location, Result: result})
		return "", fmt.Errorf("%w: %s", ErrDistributionUnavailable, result)
	}

	maxBytes := a.maxBytes()
	if resp.ContentLength > 0 && resp.ContentLength > maxBytes {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "oversize"})
		return "", fmt.Errorf("%w: oversize", ErrDistributionUnavailable)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-dist-*")
	if err != nil {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	}
	tmpName := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpName)
		}
	}()

	limit := maxBytes
	if limit < math.MaxInt64 {
		limit++
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(resp.Body, limit))
	closeErr := tmp.Close()
	if copyErr != nil {
		result := "network_error"
		if distIsTimeout(copyErr) {
			result = "timeout"
		}
		*tried = append(*tried, DistributionAttempt{Location: location, Result: result})
		return "", fmt.Errorf("%w: %s", ErrDistributionUnavailable, result)
	}
	if closeErr != nil {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	}
	if written > maxBytes {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "oversize"})
		return "", fmt.Errorf("%w: oversize", ErrDistributionUnavailable)
	}
	if !validateDistributionZIP(tmpName) {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "invalid"})
		return "", fmt.Errorf("%w: invalid", ErrDistributionUnavailable)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		*tried = append(*tried, DistributionAttempt{Location: location, Result: "access_denied"})
		return "", fmt.Errorf("%w: access_denied", ErrDistributionUnavailable)
	}
	removeTemp = false
	a.remember(rawURL, dest)
	*tried = append(*tried, DistributionAttempt{Location: location, Result: "found"})
	return dest, nil
}

func (a *DistributionAcquirer) maxBytes() int64 {
	if a.MaxBytes > 0 {
		return a.MaxBytes
	}
	return distDefaultMaxBytes
}

func (a *DistributionAcquirer) httpClient() *http.Client {
	var c http.Client
	if a.Client != nil {
		c = *a.Client
	}
	c.Timeout = 0
	return &c
}

func (a *DistributionAcquirer) cachedPath(rawURL string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.acquired[rawURL]
	return p, ok
}

func (a *DistributionAcquirer) ownerOf(p string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, ok := a.owners[p]
	return o, ok
}

func (a *DistributionAcquirer) remember(rawURL, p string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acquired == nil {
		a.acquired = make(map[string]string)
	}
	if a.owners == nil {
		a.owners = make(map[string]string)
	}
	a.acquired[rawURL] = p
	a.owners[p] = rawURL
}

func validateDistributionZIP(filePath string) bool {
	st, err := os.Stat(filePath)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 22 {
		return false
	}
	if !isZipFile(filePath) {
		return false
	}
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		return false
	}
	defer func() { _ = zr.Close() }()
	return len(zr.File) <= artifactMaxMembers
}

func distLocalMatches(dir, base string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var matches []string
	for _, entry := range entries {
		if entry.IsDir() {
			children, err := os.ReadDir(filepath.Join(dir, entry.Name()))
			if err != nil {
				continue
			}
			for _, child := range children {
				if child.IsDir() || child.Name() != base || !child.Type().IsRegular() {
					continue
				}
				matches = append(matches, filepath.Join(dir, entry.Name(), base))
			}
			continue
		}
		if entry.Name() == base && entry.Type().IsRegular() {
			matches = append(matches, filepath.Join(dir, base))
		}
	}
	sort.Strings(matches)
	return matches
}

func distIsTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func distASCIILower(value string) (string, bool) {
	for i := range len(value) {
		if value[i] >= 0x80 {
			return "", false
		}
	}
	return strings.ToLower(value), true
}

func distASCIIEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func distOrigin(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme, ok := distASCIILower(u.Scheme)
	if !ok {
		return ""
	}
	host, ok := distASCIILower(u.Hostname())
	if !ok {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func distHostAllowed(u *url.URL, allowed []string) bool {
	if u == nil {
		return false
	}
	hostname, ok := distASCIILower(strings.TrimSuffix(u.Hostname(), "."))
	if !ok {
		return false
	}
	port := u.Port()
	defaultPort := ""
	if scheme, ok := distASCIILower(u.Scheme); ok {
		switch scheme {
		case "https":
			defaultPort = "443"
		case "http":
			defaultPort = "80"
		}
	}
	portIsDefault := port == "" || (defaultPort != "" && port == defaultPort)
	for _, raw := range allowed {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			parsed, err := url.Parse(entry)
			if err != nil || parsed.Host == "" {
				continue
			}
			entry = parsed.Host
		}
		if at := strings.LastIndexByte(entry, '@'); at >= 0 {
			entry = entry[at+1:]
		}
		entry, ok := distASCIILower(strings.TrimSuffix(entry, "."))
		if !ok {
			continue
		}
		entryHost, entryPort, err := net.SplitHostPort(entry)
		if err != nil {
			if strings.Trim(entry, "[]") == hostname && portIsDefault {
				return true
			}
			continue
		}
		entryHost = strings.Trim(entryHost, "[]")
		if entryHost != hostname {
			continue
		}
		if entryPort == port || (port == "" && entryPort != "" && entryPort == defaultPort) {
			return true
		}
	}
	return false
}

func distSafeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return distUnparseableURL
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return distUnparseableURL
	}
	if strings.ContainsAny(u.Host, " \t\r\n\\") {
		return distUnparseableURL
	}
	safe := url.URL{
		Scheme: "https",
		Host:   u.Host,
		Path:   u.Path,
	}
	return safe.String()
}

type distBasicRetryPlan struct {
	URL      *url.URL
	Username string
	Password string
	Unusable string
}

func distBasicRetry(link *url.URL, resp *http.Response) (distBasicRetryPlan, bool) {
	if resp.StatusCode != http.StatusUnauthorized || !distBasicChallenge(resp) {
		return distBasicRetryPlan{}, false
	}
	username, password := os.Getenv("NEXUS_USERNAME"), os.Getenv("NEXUS_PASSWORD")
	if username == "" || password == "" {
		return distBasicRetryPlan{}, false
	}
	if link == nil || resp.Request == nil || resp.Request.URL == nil {
		return distBasicRetryPlan{}, false
	}
	scheme, ok := distASCIILower(resp.Request.URL.Scheme)
	if !ok || scheme != "https" {
		return distBasicRetryPlan{}, false
	}
	if _, ok := distASCIILower(link.Hostname()); !ok {
		return distBasicRetryPlan{}, false
	}
	if _, ok := distASCIILower(resp.Request.URL.Hostname()); !ok {
		return distBasicRetryPlan{}, false
	}
	if distOrigin(resp.Request.URL) != distOrigin(link) {
		return distBasicRetryPlan{}, false
	}
	if strings.Contains(username, ":") {
		return distBasicRetryPlan{Unusable: distCredentialCauseColon}, false
	}
	if distHasControlChar(username) || distHasControlChar(password) {
		return distBasicRetryPlan{Unusable: distCredentialCauseCtrl}, false
	}
	return distBasicRetryPlan{URL: resp.Request.URL, Username: username, Password: password}, true
}

func distHasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func distBasicChallenge(resp *http.Response) bool {
	for _, value := range resp.Header.Values("Www-Authenticate") {
		for _, challenge := range distSplitChallenges(value) {
			if distASCIIEqualFold(distChallengeScheme(challenge), "basic") {
				return true
			}
		}
	}
	return false
}

func distSplitChallenges(value string) []string {
	var parts []string
	quoted, escaped, start := false, false, 0
	for i := range len(value) {
		c := value[i]
		if quoted {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case ',':
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}
	return append(parts, value[start:])
}

func distChallengeScheme(challenge string) string {
	challenge = strings.Trim(challenge, " \t")
	end := strings.IndexAny(challenge, " \t=")
	if end < 0 {
		return challenge
	}
	if strings.HasPrefix(strings.TrimLeft(challenge[end:], " \t"), "=") {
		return ""
	}
	return challenge[:end]
}

func distRetryClient(base *http.Client) (*http.Client, string) {
	copied := *base
	var transport *http.Transport
	switch t := base.Transport.(type) {
	case *http.Transport:
		transport = t
	case nil:
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = dt
		}
	}
	if transport == nil {
		if strings.Contains(distGODEBUGAtInit, "http2debug=1") || strings.Contains(distGODEBUGAtInit, "http2debug=2") {
			return nil, distCredentialCauseH2Dbg
		}
		return &copied, ""
	}
	clone := transport.Clone()
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(false)
	clone.Protocols = protocols
	clone.ForceAttemptHTTP2 = false
	clone.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	clone.DisableKeepAlives = true
	if clone.TLSClientConfig != nil {
		var nextProtos []string
		for _, proto := range clone.TLSClientConfig.NextProtos {
			if proto != "h2" {
				nextProtos = append(nextProtos, proto)
			}
		}
		clone.TLSClientConfig.NextProtos = nextProtos
	}
	copied.Transport = clone
	return &copied, ""
}
