package ipguard

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func TestModuleRegistration(t *testing.T) {
	for _, name := range []string{"caddy.listeners.ip_guard", "caddy.packetconns.ip_guard"} {
		if _, err := caddy.GetModule(name); err != nil {
			t.Errorf("module %s is not registered: %v", name, err)
		}
	}
}

func TestJSONUnmarshal(t *testing.T) {
	var wrapper ListenerWrapper
	if err := json.Unmarshal([]byte(`{
		"mode": "allow",
		"files": ["/tmp/a.cidrs", "/tmp/b.cidrs"],
		"ports": ["443", "8443-8450"],
		"domains": ["example.com", "*.example.com"],
		"allow_loopback": true,
		"refresh_interval": "30s",
		"inspect_timeout": "2s"
	}`), &wrapper); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}

	if wrapper.Mode != "allow" {
		t.Errorf("Mode = %q, want allow", wrapper.Mode)
	}
	if len(wrapper.Files) != 2 || wrapper.Files[1] != "/tmp/b.cidrs" {
		t.Errorf("Files = %#v", wrapper.Files)
	}
	if len(wrapper.Ports) != 2 || wrapper.Ports[0] != "443" {
		t.Errorf("Ports = %#v", wrapper.Ports)
	}
	if len(wrapper.Domains) != 2 || wrapper.Domains[1] != "*.example.com" {
		t.Errorf("Domains = %#v", wrapper.Domains)
	}
	if !wrapper.AllowLoopback {
		t.Error("AllowLoopback = false, want true")
	}
	if time.Duration(wrapper.RefreshInterval) != 30*time.Second {
		t.Errorf("RefreshInterval = %v, want 30s", time.Duration(wrapper.RefreshInterval))
	}
	if time.Duration(wrapper.InspectTimeout) != 2*time.Second {
		t.Errorf("InspectTimeout = %v, want 2s", time.Duration(wrapper.InspectTimeout))
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	cfg := &Config{}
	d := caddyfile.NewTestDispenser(`ip_guard {
		mode allow
		file /tmp/a.cidrs /tmp/b.cidrs
		port 443
		ports 8443-8450
		domain example.com
		domains *.example.com
		allow_loopback
		refresh_interval 30s
		inspect_timeout 2s
	}`)

	if err := cfg.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile: %v", err)
	}
	if cfg.Mode != "allow" {
		t.Errorf("Mode = %q, want allow", cfg.Mode)
	}
	if strings.Join(cfg.Files, ",") != "/tmp/a.cidrs,/tmp/b.cidrs" {
		t.Errorf("Files = %#v", cfg.Files)
	}
	if strings.Join(cfg.Ports, ",") != "443,8443-8450" {
		t.Errorf("Ports = %#v", cfg.Ports)
	}
	if strings.Join(cfg.Domains, ",") != "example.com,*.example.com" {
		t.Errorf("Domains = %#v", cfg.Domains)
	}
	if !cfg.AllowLoopback {
		t.Error("AllowLoopback = false, want true")
	}
	if time.Duration(cfg.RefreshInterval) != 30*time.Second {
		t.Errorf("RefreshInterval = %v, want 30s", time.Duration(cfg.RefreshInterval))
	}
	if time.Duration(cfg.InspectTimeout) != 2*time.Second {
		t.Errorf("InspectTimeout = %v, want 2s", time.Duration(cfg.InspectTimeout))
	}
}

func TestAllowLoopbackBooleanValues(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  bool
	}{
		{name: "bare directive", input: "ip_guard {\n\tallow_loopback\n}", want: true},
		{name: "explicit true", input: "ip_guard {\n\tallow_loopback true\n}", want: true},
		{name: "explicit false", input: "ip_guard {\n\tallow_loopback false\n}", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			d := caddyfile.NewTestDispenser(tc.input)
			if err := cfg.UnmarshalCaddyfile(d); err != nil {
				t.Fatalf("UnmarshalCaddyfile: %v", err)
			}
			if cfg.AllowLoopback != tc.want {
				t.Fatalf("AllowLoopback = %v, want %v", cfg.AllowLoopback, tc.want)
			}
		})
	}
}

func TestUnmarshalCaddyfileErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "argument on same line", input: "ip_guard allow {\n}"},
		{name: "mode without argument", input: "ip_guard {\n\tmode\n}"},
		{name: "mode with two arguments", input: "ip_guard {\n\tmode allow deny\n}"},
		{name: "files without argument", input: "ip_guard {\n\tfiles\n}"},
		{name: "ports without argument", input: "ip_guard {\n\tports\n}"},
		{name: "domains without argument", input: "ip_guard {\n\tdomains\n}"},
		{name: "unknown subdirective", input: "ip_guard {\n\tmode allow\n\tnope x\n}"},
		{name: "invalid refresh duration", input: "ip_guard {\n\trefresh_interval nope\n}"},
		{name: "invalid inspect timeout", input: "ip_guard {\n\tinspect_timeout nope\n}"},
		{name: "invalid allow loopback", input: "ip_guard {\n\tallow_loopback maybe\n}"},
		{name: "allow loopback with two arguments", input: "ip_guard {\n\tallow_loopback true false\n}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			d := caddyfile.NewTestDispenser(tc.input)
			if err := cfg.UnmarshalCaddyfile(d); err == nil {
				t.Fatal("expected a parse error")
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	file := writeListFile(t, "192.0.2.1\n")

	for _, tc := range []struct {
		name string
		cfg  *Config
	}{
		{name: "missing mode", cfg: &Config{Files: []string{file}}},
		{name: "bad mode", cfg: &Config{Mode: "maybe", Files: []string{file}}},
		{name: "missing files", cfg: &Config{Mode: "deny"}},
		{name: "empty file path", cfg: &Config{Mode: "deny", Files: []string{" "}}},
		{name: "bad port", cfg: &Config{Mode: "deny", Files: []string{file}, Ports: []string{"99999"}}},
		{name: "bad domain", cfg: &Config{Mode: "deny", Files: []string{file}, Domains: []string{"http://example.com"}}},
		{name: "negative refresh", cfg: &Config{Mode: "deny", Files: []string{file}, RefreshInterval: caddy.Duration(-time.Second)}},
		{name: "negative inspect timeout", cfg: &Config{Mode: "deny", Files: []string{file}, InspectTimeout: caddy.Duration(-time.Second)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.provision(nil); err == nil {
				t.Fatal("expected a provisioning error")
			}
		})
	}
}

func TestRefreshInterval(t *testing.T) {
	path := writeListFile(t, "192.0.2.0/24\n")
	cfg := &Config{
		Mode:            "deny",
		Files:           []string{path},
		RefreshInterval: caddy.Duration(10 * time.Millisecond),
	}
	provisionConfig(t, cfg)

	oldAddr := netip.MustParseAddr("192.0.2.1")
	newAddr := netip.MustParseAddr("198.51.100.1")
	if !cfg.prefixes.Load().contains(oldAddr) {
		t.Fatal("initial list was not loaded")
	}
	if cfg.prefixes.Load().contains(newAddr) {
		t.Fatal("new list entry unexpectedly present before refresh")
	}

	replacement := filepath.Join(filepath.Dir(path), "replacement.cidrs")
	if err := os.WriteFile(replacement, []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatalf("writing replacement list: %v", err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatalf("replacing list atomically: %v", err)
	}

	waitFor(t, 2*time.Second, func() bool {
		current := cfg.prefixes.Load()
		return current.contains(newAddr) && !current.contains(oldAddr)
	})
}
