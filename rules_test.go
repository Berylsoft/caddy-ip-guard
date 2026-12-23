package ipguard

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLoadPrefixSets(t *testing.T) {
	path := writeListFile(t, "\ufeff# office ranges\r\n"+
		"192.0.2.0/24 # documentation network\r\n"+
		"\r\n"+
		"198.51.100.7\r\n"+
		"2001:db8::/32\r\n"+
		"::ffff:203.0.113.0/120\r\n"+
		"192.0.2.99/24\r\n")

	set, stamps, err := loadPrefixSets([]string{path})
	if err != nil {
		t.Fatalf("loadPrefixSets: %v", err)
	}
	if set.count != 4 {
		t.Fatalf("prefix count: got %d, want 4", set.count)
	}
	if len(stamps) != 1 || stamps[0].info == nil {
		t.Fatalf("missing file stamps: %#v", stamps)
	}

	for _, tc := range []struct {
		addr string
		want bool
	}{
		{addr: "192.0.2.1", want: true},
		{addr: "192.0.2.255", want: true},
		{addr: "192.0.3.1", want: false},
		{addr: "198.51.100.7", want: true},
		{addr: "198.51.100.8", want: false},
		{addr: "2001:db8::1", want: true},
		{addr: "2001:db8:1::1", want: true},
		{addr: "203.0.113.9", want: true},
		{addr: "::ffff:192.0.2.9", want: true},
		{addr: "::ffff:198.51.100.8", want: false},
		{addr: "2001:db9::1", want: false},
	} {
		if got := set.contains(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("contains(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestPrefixFileErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{name: "bad prefix length", content: "192.0.2.0/33\n", want: "invalid CIDR"},
		{name: "two entries on one line", content: "192.0.2.0/24 198.51.100.0/24\n", want: "one IP address or CIDR per line"},
		{name: "not an address", content: "not-an-address\n", want: "invalid IP address or CIDR"},
		{name: "bad IPv6 prefix", content: "2001:db8::/129\n", want: "invalid CIDR"},
		{name: "valid line before bad line", content: "192.0.2.1\n\nnope\n", want: ":3:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeListFile(t, tc.content)
			_, _, err := loadPrefixSets([]string{path})
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}

	if _, _, err := loadPrefixSets([]string{"/path/that/does/not/exist"}); err == nil {
		t.Fatal("expected an error for a missing file")
	}
	if _, _, err := loadPrefixSets([]string{t.TempDir()}); err == nil {
		t.Fatal("expected an error for a directory")
	}
}

func TestFilesChanged(t *testing.T) {
	path := writeListFile(t, "192.0.2.0/24\n")
	_, stamps, err := loadPrefixSets([]string{path})
	if err != nil {
		t.Fatalf("loadPrefixSets: %v", err)
	}

	changed, err := filesChanged([]string{path}, stamps)
	if err != nil {
		t.Fatalf("filesChanged: %v", err)
	}
	if changed {
		t.Fatal("unchanged file reported as changed")
	}

	if err := writeFileForTest(path, "198.51.100.0/24\n"); err != nil {
		t.Fatalf("rewriting file: %v", err)
	}
	changed, err = filesChanged([]string{path}, stamps)
	if err != nil {
		t.Fatalf("filesChanged after write: %v", err)
	}
	if !changed {
		t.Fatal("modified file not reported as changed")
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts([]string{"443", "8000-8002", "8001-8005", "10"})
	if err != nil {
		t.Fatalf("parsePorts: %v", err)
	}
	want := portSet{
		{first: 10, last: 10},
		{first: 443, last: 443},
		{first: 8000, last: 8005},
	}
	if len(ports) != len(want) {
		t.Fatalf("ports: got %#v, want %#v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports[%d] = %#v, want %#v", i, ports[i], want[i])
		}
	}

	for _, port := range []int{10, 443, 8000, 8002, 8005} {
		if !ports.contains(port) {
			t.Errorf("ports should contain %d", port)
		}
	}
	for _, port := range []int{0, 9, 11, 442, 444, 7999, 8006} {
		if ports.contains(port) {
			t.Errorf("ports should not contain %d", port)
		}
	}

	empty, err := parsePorts(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty port list: got %#v, %v", empty, err)
	}
}

func TestParsePortsErrors(t *testing.T) {
	for _, value := range []string{"", "0", "65536", "100-50", "abc", "-1", "1-2-3", "443--444", "443/tcp"} {
		t.Run(value, func(t *testing.T) {
			if _, err := parsePorts([]string{value}); err == nil {
				t.Fatalf("parsePorts(%q) succeeded; want error", value)
			}
		})
	}
}

func TestDomainMatcher(t *testing.T) {
	matcher, err := parseDomains([]string{
		"Example.COM.",
		"*.Example.com",
		"*.example.com",
		"localhost",
		"bücher.example",
	})
	if err != nil {
		t.Fatalf("parseDomains: %v", err)
	}
	if len(matcher.wildcards) != 1 {
		t.Fatalf("wildcard count: got %d, want 1", len(matcher.wildcards))
	}

	for _, tc := range []struct {
		host string
		want bool
	}{
		{host: "example.com", want: true},
		{host: "www.example.com", want: true},
		{host: "api.example.com", want: true},
		{host: "a.b.example.com", want: false},
		{host: "localhost", want: true},
		{host: "xn--bcher-kva.example", want: true},
	} {
		if got := matcher.matches(tc.host); got != tc.want {
			t.Errorf("matches(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestDomainParsingErrors(t *testing.T) {
	for _, value := range []string{
		"", "*", "*.", "a..b", "-bad.example", "bad-.example",
		"example.com:443", "http://example.com", "foo.*.example",
		"exa mple.com", "_service.example",
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := parseDomains([]string{value}); err == nil {
				t.Fatalf("parseDomains(%q) succeeded; want error", value)
			}
		})
	}
}

func TestNormalizeObservedHost(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{raw: "Example.COM.:8443", want: "example.com", ok: true},
		{raw: "example.com", want: "example.com", ok: true},
		{raw: "api.example.com:443", want: "api.example.com", ok: true},
		{raw: "localhost", want: "localhost", ok: true},
		{raw: "*.example.com", ok: false},
		{raw: "example.com/path", ok: false},
		{raw: "exa mple.com", ok: false},
		{raw: "", ok: false},
		{raw: "[::1]:443", ok: false},
	} {
		got, ok := normalizeObservedHost(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("normalizeObservedHost(%q) = %q, %v; want %q, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestInitialDecision(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	listed := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("198.51.100.1")

	for _, tc := range []struct {
		name       string
		mode       string
		ports      []string
		port       int
		portKnown  bool
		domains    []string
		wantListed initialDecision
		wantOther  initialDecision
	}{
		{
			name: "allow everything", mode: "allow",
			wantListed: initialAllow, wantOther: initialReject,
		},
		{
			name: "deny everything", mode: "deny",
			wantListed: initialReject, wantOther: initialAllow,
		},
		{
			name: "allow with port match", mode: "allow", ports: []string{"443"}, port: 443, portKnown: true,
			wantListed: initialAllow, wantOther: initialReject,
		},
		{
			name: "allow with port mismatch", mode: "allow", ports: []string{"443"}, port: 80, portKnown: true,
			wantListed: initialAllow, wantOther: initialAllow,
		},
		{
			name: "allow with unknown port", mode: "allow", ports: []string{"443"}, portKnown: false,
			wantListed: initialAllow, wantOther: initialAllow,
		},
		{
			name: "deny with port mismatch", mode: "deny", ports: []string{"443"}, port: 80, portKnown: true,
			wantListed: initialAllow, wantOther: initialAllow,
		},
		{
			name: "allow with domain scope", mode: "allow", domains: []string{"admin.example.com"},
			wantListed: initialAllow, wantOther: initialInspect,
		},
		{
			name: "deny with domain scope", mode: "deny", domains: []string{"admin.example.com"},
			wantListed: initialInspect, wantOther: initialAllow,
		},
		{
			name: "allow with domain and port match", mode: "allow", ports: []string{"443"}, port: 443, portKnown: true, domains: []string{"admin.example.com"},
			wantListed: initialAllow, wantOther: initialInspect,
		},
		{
			name: "allow with domain and port mismatch", mode: "allow", ports: []string{"443"}, port: 80, portKnown: true, domains: []string{"admin.example.com"},
			wantListed: initialAllow, wantOther: initialAllow,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestConfig(t, tc.mode, []string{path}, tc.ports, tc.domains)
			if got := cfg.initialDecision(listed, tc.port, tc.portKnown); got != tc.wantListed {
				t.Errorf("initialDecision(listed) = %v, want %v", got, tc.wantListed)
			}
			if got := cfg.initialDecision(other, tc.port, tc.portKnown); got != tc.wantOther {
				t.Errorf("initialDecision(other) = %v, want %v", got, tc.wantOther)
			}
		})
	}
}

func TestDropPacket(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	listed := netip.MustParseAddr("192.0.2.1")

	cfg := newTestConfig(t, "deny", []string{path}, []string{"443"}, []string{"admin.example.com"})
	if !cfg.dropPacket(listed, 443, true) {
		t.Error("listed peer on a scoped port should be dropped")
	}
	if cfg.dropPacket(listed, 80, true) {
		t.Error("listed peer outside the port scope should not be dropped")
	}
	if cfg.dropPacket(netip.MustParseAddr("198.51.100.1"), 443, true) {
		t.Error("unlisted peer in deny mode should not be dropped")
	}

	cfg = newTestConfig(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	if !cfg.dropPacket(netip.MustParseAddr("198.51.100.1"), 443, true) {
		t.Error("unlisted peer in allow mode with a domain scope should be dropped over UDP")
	}
	if cfg.dropPacket(netip.MustParseAddr("192.0.2.1"), 443, true) {
		t.Error("listed peer in allow mode should not be dropped")
	}
}

func TestLoopbackExemption(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mode          string
		content       string
		domains       []string
		allowLoopback bool
		peer          string
		wantInitial   initialDecision
		wantDrop      bool
	}{
		{
			name: "allow mode loopback enabled", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: true, peer: "127.0.0.1", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "allow mode loopback disabled", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: false, peer: "127.0.0.1", wantInitial: initialReject, wantDrop: true,
		},
		{
			name: "allow mode non-loopback remains rejected", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: true, peer: "198.51.100.1", wantInitial: initialReject, wantDrop: true,
		},
		{
			name: "allow mode IPv6 loopback", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: true, peer: "::1", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "allow mode wider loopback range", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: true, peer: "127.0.0.2", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "allow mode IPv4-mapped loopback", mode: "allow", content: "192.0.2.1\n",
			allowLoopback: true, peer: "::ffff:127.0.0.1", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "allow mode loopback skips domain inspection", mode: "allow", content: "192.0.2.1\n",
			domains: []string{"admin.example.com"}, allowLoopback: true, peer: "127.0.0.1",
			wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "allow mode non-loopback still inspects domain", mode: "allow", content: "192.0.2.1\n",
			domains: []string{"admin.example.com"}, allowLoopback: true, peer: "198.51.100.1",
			wantInitial: initialInspect, wantDrop: true,
		},
		{
			name: "deny mode loopback listed with option", mode: "deny", content: "127.0.0.1\n",
			allowLoopback: true, peer: "127.0.0.1", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "deny mode loopback listed without option", mode: "deny", content: "127.0.0.1\n",
			allowLoopback: false, peer: "127.0.0.1", wantInitial: initialReject, wantDrop: true,
		},
		{
			name: "deny mode IPv6 loopback listed with option", mode: "deny", content: "::1\n",
			allowLoopback: true, peer: "::1", wantInitial: initialAllow, wantDrop: false,
		},
		{
			name: "deny mode non-loopback listed with option", mode: "deny", content: "198.51.100.1\n",
			allowLoopback: true, peer: "198.51.100.1", wantInitial: initialReject, wantDrop: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeListFile(t, tc.content)
			cfg := provisionConfig(t, &Config{
				Mode:          tc.mode,
				Files:         []string{path},
				Domains:       tc.domains,
				AllowLoopback: tc.allowLoopback,
			})
			peer := netip.MustParseAddr(tc.peer)
			if got := cfg.initialDecision(peer, 443, true); got != tc.wantInitial {
				t.Errorf("initialDecision(%s) = %v, want %v", tc.peer, got, tc.wantInitial)
			}
			if got := cfg.dropPacket(peer, 443, true); got != tc.wantDrop {
				t.Errorf("dropPacket(%s) = %v, want %v", tc.peer, got, tc.wantDrop)
			}
		})
	}
}

func TestParseMode(t *testing.T) {
	for raw, want := range map[string]filterMode{
		"allow":     modeAllow,
		"whitelist": modeAllow,
		"ALLOW":     modeAllow,
		"deny":      modeDeny,
		"blacklist": modeDeny,
	} {
		got, err := parseMode(raw)
		if err != nil {
			t.Fatalf("parseMode(%q): %v", raw, err)
		}
		if got != want {
			t.Errorf("parseMode(%q) = %v, want %v", raw, got, want)
		}
	}
	for _, raw := range []string{"", "block", "permit"} {
		if _, err := parseMode(raw); err == nil {
			t.Errorf("parseMode(%q) succeeded; want error", raw)
		}
	}
}
