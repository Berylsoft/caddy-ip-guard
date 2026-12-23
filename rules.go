package ipguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

type filterMode uint8

const (
	modeUnset filterMode = iota
	modeAllow
	modeDeny
)

func parseMode(raw string) (filterMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return modeUnset, errors.New("mode is required")
	case "allow", "whitelist":
		return modeAllow, nil
	case "deny", "blacklist":
		return modeDeny, nil
	default:
		return modeUnset, fmt.Errorf("invalid mode %q (want allow or deny)", raw)
	}
}

func (m filterMode) String() string {
	switch m {
	case modeAllow:
		return "allow"
	case modeDeny:
		return "deny"
	default:
		return "unset"
	}
}

// rejects reports whether a peer with the given list membership is rejected,
// without considering the configured scope.
func (m filterMode) rejects(listed bool) bool {
	switch m {
	case modeAllow:
		return !listed
	case modeDeny:
		return listed
	default:
		return false
	}
}

// prefixSet is a set of CIDR prefixes with a fast membership test. Prefixes
// are grouped by prefix length, so a lookup performs one masked comparison and
// map lookup per distinct prefix length instead of one per configured prefix.
type prefixSet struct {
	byBits map[int]map[netip.Addr]struct{}
	count  int
}

func newPrefixSet() *prefixSet {
	return &prefixSet{byBits: make(map[int]map[netip.Addr]struct{})}
}

func (s *prefixSet) add(prefix netip.Prefix) {
	addr, bits := prefix.Addr(), prefix.Bits()

	// Incoming IPv4-mapped IPv6 addresses are unmapped for matching. Apply the
	// same normalization to prefixes that fall entirely inside the mapped
	// range, so an IPv4 address can match an explicitly mapped prefix.
	if addr.Is4In6() && bits >= 96 {
		addr = addr.Unmap()
		bits -= 96
	}
	addr = addr.WithZone("")
	prefix = netip.PrefixFrom(addr, bits).Masked()
	bits = prefix.Bits()

	byAddr := s.byBits[bits]
	if byAddr == nil {
		byAddr = make(map[netip.Addr]struct{})
		s.byBits[bits] = byAddr
	}
	if _, exists := byAddr[prefix.Addr()]; exists {
		return
	}
	byAddr[prefix.Addr()] = struct{}{}
	s.count++
}

func (s *prefixSet) contains(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for bits, byAddr := range s.byBits {
		if bits > addr.BitLen() {
			continue
		}
		masked := netip.PrefixFrom(addr, bits).Masked().Addr()
		if _, ok := byAddr[masked]; ok {
			return true
		}
	}
	return false
}

type fileStamp struct {
	info os.FileInfo
}

// loadPrefixSets parses all files into one set. File metadata is captured
// before each file is read; if a file changes between the stat and the read,
// the recorded stamp is older than the content, so the next refresh still sees
// a change and reloads it.
func loadPrefixSets(paths []string) (*prefixSet, []fileStamp, error) {
	set := newPrefixSet()
	stamps := make([]fileStamp, len(paths))

	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, nil, fmt.Errorf("ip_guard: stat IP list %q: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("ip_guard: IP list %q is not a regular file", path)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("ip_guard: read IP list %q: %w", path, err)
		}
		if err := parsePrefixFile(path, data, set); err != nil {
			return nil, nil, err
		}
		stamps[i] = fileStamp{info: info}
	}

	return set, stamps, nil
}

func filesChanged(paths []string, stamps []fileStamp) (bool, error) {
	if len(paths) != len(stamps) {
		return true, nil
	}
	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return false, fmt.Errorf("stat IP list %q: %w", path, err)
		}
		old := stamps[i].info
		if old == nil || !os.SameFile(old, info) ||
			!old.ModTime().Equal(info.ModTime()) || old.Size() != info.Size() {
			return true, nil
		}
	}
	return false, nil
}

// parsePrefixFile reads one IP address or CIDR per line. It accepts, in
// addition to the documented format, a UTF-8 BOM, CRLF line endings, blank
// lines, full-line comments, and trailing comments introduced by '#'.
func parsePrefixFile(path string, data []byte, set *prefixSet) error {
	text := strings.TrimPrefix(string(data), "\ufeff")
	for lineNumber, raw := range strings.Split(text, "\n") {
		line := raw
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != 1 {
			return fmt.Errorf("%s:%d: expected one IP address or CIDR per line", path, lineNumber+1)
		}

		prefix, err := parsePrefixOrAddress(fields[0])
		if err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNumber+1, err)
		}
		set.add(prefix)
	}
	return nil
}

func parsePrefixOrAddress(token string) (netip.Prefix, error) {
	if strings.Contains(token, "/") {
		prefix, err := netip.ParsePrefix(token)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", token, err)
		}
		return prefix, nil
	}

	addr, err := netip.ParseAddr(token)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or CIDR %q: %w", token, err)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

type portRange struct {
	first int
	last  int
}

type portSet []portRange

func parsePorts(raw []string) (portSet, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	ranges := make(portSet, 0, len(raw))
	for _, value := range raw {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, errors.New("port must not be empty")
		}
		r, err := parsePortRange(value)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, r)
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].first == ranges[j].first {
			return ranges[i].last < ranges[j].last
		}
		return ranges[i].first < ranges[j].first
	})

	merged := make(portSet, 0, len(ranges))
	for _, r := range ranges {
		if n := len(merged); n > 0 && r.first <= merged[n-1].last+1 {
			if r.last > merged[n-1].last {
				merged[n-1].last = r.last
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

func parsePortRange(value string) (portRange, error) {
	firstRaw, lastRaw, isRange := strings.Cut(value, "-")
	first, err := parsePortNumber(firstRaw)
	if err != nil {
		return portRange{}, err
	}
	if !isRange {
		return portRange{first: first, last: first}, nil
	}

	last, err := parsePortNumber(lastRaw)
	if err != nil {
		return portRange{}, err
	}
	if last < first {
		return portRange{}, fmt.Errorf("invalid port range %q: end port is lower than start port", value)
	}
	return portRange{first: first, last: last}, nil
}

func parsePortNumber(raw string) (int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", raw)
		}
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be between 1 and 65535", raw)
	}
	return port, nil
}

func (s portSet) contains(port int) bool {
	index := sort.Search(len(s), func(i int) bool {
		return s[i].last >= port
	})
	return index < len(s) && s[index].first <= port
}

type domainMatcher struct {
	exact     map[string]struct{}
	wildcards []string
}

func parseDomains(raw []string) (domainMatcher, error) {
	var matcher domainMatcher
	if len(raw) == 0 {
		return matcher, nil
	}

	matcher.exact = make(map[string]struct{})
	seenWildcards := make(map[string]struct{})

	for _, value := range raw {
		value = strings.TrimSpace(value)
		if value == "" {
			return domainMatcher{}, errors.New("domain must not be empty")
		}

		wildcard := strings.HasPrefix(value, "*.")
		base := value
		if wildcard {
			base = value[2:]
		}
		if strings.Contains(base, "*") {
			return domainMatcher{}, fmt.Errorf("invalid domain %q: '*' is only allowed as a leading '*.' wildcard", value)
		}

		hostname, err := normalizeHostname(base)
		if err != nil {
			return domainMatcher{}, fmt.Errorf("invalid domain %q: %w", value, err)
		}

		if wildcard {
			if _, exists := seenWildcards[hostname]; !exists {
				seenWildcards[hostname] = struct{}{}
				matcher.wildcards = append(matcher.wildcards, hostname)
			}
			continue
		}
		matcher.exact[hostname] = struct{}{}
	}

	return matcher, nil
}

func (m domainMatcher) configured() bool {
	return len(m.exact) > 0 || len(m.wildcards) > 0
}

// matches checks a normalized hostname. A wildcard matches exactly one label:
// "*.example.com" matches "api.example.com" but not "example.com" or
// "a.b.example.com", mirroring Caddy's host matcher.
func (m domainMatcher) matches(host string) bool {
	if host == "" {
		return false
	}
	if _, ok := m.exact[host]; ok {
		return true
	}
	for _, base := range m.wildcards {
		suffix := "." + base
		if !strings.HasSuffix(host, suffix) {
			continue
		}
		label := strings.TrimSuffix(host, suffix)
		if label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}

// normalizeHostname validates and canonicalizes a hostname without a port.
// Hostnames are lowercased, converted from IDNA to ASCII, and must consist of
// valid DNS labels.
func normalizeHostname(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", errors.New("hostname must not be empty")
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", errors.New("hostname must not be empty")
	}
	if strings.ContainsAny(host, ":/\\[] \t\r\n") {
		return "", errors.New("hostname must not contain a port, path, scheme, brackets, or whitespace")
	}

	ascii, err := idna.ToASCII(strings.ToLower(host))
	if err != nil {
		return "", fmt.Errorf("converting to ASCII: %w", err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", errors.New("hostname is longer than 253 characters")
	}

	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 {
			return "", errors.New("hostname contains an empty or overly long label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("hostname label must not start or end with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			char := label[i]
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return "", fmt.Errorf("hostname contains invalid character %q", char)
		}
	}

	return ascii, nil
}

// normalizeObservedHost canonicalizes a TLS SNI value or HTTP Host header.
// Unlike configured domains, it accepts a host:port authority and strips the
// port. It reports false for values that cannot be interpreted as a DNS name.
func normalizeObservedHost(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}

	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}

	normalized, err := normalizeHostname(host)
	if err != nil {
		return "", false
	}
	return normalized, true
}

type initialDecision uint8

const (
	initialAllow initialDecision = iota
	initialInspect
	initialReject
)

// initialDecision decides what to do with a TCP peer before reading any data.
// It returns initialInspect only when the IP rule would reject the peer and
// the configured domain scope can change that outcome. Loopback peers are
// allowed immediately when allow_loopback is enabled.
func (c *Config) initialDecision(peer netip.Addr, port int, portKnown bool) initialDecision {
	if c.allowLoopback && isLoopbackAddr(peer) {
		return initialAllow
	}

	set := c.prefixes.Load()
	listed := set != nil && set.contains(peer)
	if !c.mode.rejects(listed) {
		return initialAllow
	}
	if len(c.ports) > 0 && (!portKnown || !c.ports.contains(port)) {
		return initialAllow
	}
	if !c.domains.configured() {
		return initialReject
	}
	return initialInspect
}

// dropPacket reports whether a UDP packet must be dropped. QUIC encrypts the
// SNI, so a domain scope cannot be evaluated per request. Reject-worthy peers
// are therefore dropped on every scoped port whenever domains are configured;
// this fails closed instead of allowing HTTP/3 to bypass a domain-scoped rule.
// Loopback peers are never dropped when allow_loopback is enabled.
func (c *Config) dropPacket(peer netip.Addr, port int, portKnown bool) bool {
	if c.allowLoopback && isLoopbackAddr(peer) {
		return false
	}

	set := c.prefixes.Load()
	listed := set != nil && set.contains(peer)
	if !c.mode.rejects(listed) {
		return false
	}
	if len(c.ports) > 0 && (!portKnown || !c.ports.contains(port)) {
		return false
	}
	return true
}

func isLoopbackAddr(addr netip.Addr) bool {
	return addr.IsValid() && addr.Unmap().IsLoopback()
}

func peerIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}

	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return ip.Unmap().WithZone(""), true
	case *net.UDPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return ip.Unmap().WithZone(""), true
	case *net.IPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return ip.Unmap().WithZone(""), true
	}

	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

func localPort(addr net.Addr) (int, bool) {
	if addr == nil {
		return 0, false
	}

	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil {
			return 0, false
		}
		port = a.Port
	case *net.UDPAddr:
		if a == nil {
			return 0, false
		}
		port = a.Port
	default:
		_, portString, err := net.SplitHostPort(addr.String())
		if err != nil {
			return 0, false
		}
		port, err = strconv.Atoi(portString)
		if err != nil {
			return 0, false
		}
	}
	return port, port > 0 && port <= 65535
}
