package ipguard

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
)

const defaultInspectTimeout = 5 * time.Second

// Config is the configuration shared by the TCP listener wrapper and the UDP
// packet connection wrapper.
type Config struct {
	// Mode selects whether the lists are an allow list or a deny list.
	// Accepted values are "allow" (aliases: "whitelist") and "deny"
	// (aliases: "blacklist").
	Mode string `json:"mode,omitempty"`

	// Files is the list of files containing IP addresses or CIDR prefixes, one
	// per line. Empty lines and lines whose first non-space character is '#'
	// are ignored. A trailing '# comment' is also ignored.
	Files []string `json:"files,omitempty"`

	// AllowLoopback lets loopback source addresses (127.0.0.0/8 and ::1) bypass
	// the filter. It applies to both modes and to both the TCP listener wrapper
	// and the UDP packet connection wrapper. Default: false.
	AllowLoopback bool `json:"allow_loopback,omitempty"`

	// Ports restricts the filter to these local destination ports. Entries may
	// be single ports ("443") or inclusive ranges ("8443-8450"). If empty, the
	// filter applies to every port.
	Ports []string `json:"ports,omitempty"`

	// Domains restricts the filter to these destination domains. Entries are
	// exact host names ("example.com") or single-label wildcards
	// ("*.example.com"). If empty, the filter applies to every domain.
	Domains []string `json:"domains,omitempty"`

	// RefreshInterval makes the wrappers re-read Files periodically without
	// reloading Caddy. Zero disables automatic refresh. Changes to Files are
	// applied atomically; if a reload fails, the previous lists are kept and
	// the error is logged. Other configuration changes still require a Caddy
	// reload.
	RefreshInterval caddy.Duration `json:"refresh_interval,omitempty"`

	// InspectTimeout bounds how long the TCP wrapper waits for the TLS
	// ClientHello or HTTP request headers it needs to determine the domain.
	// Default: 5s. It has no effect when Domains is empty.
	InspectTimeout caddy.Duration `json:"inspect_timeout,omitempty"`

	logger         *zap.Logger
	mode           filterMode
	files          []string
	ports          portSet
	domains        domainMatcher
	prefixes       atomic.Pointer[prefixSet]
	allowLoopback  bool
	refresh        time.Duration
	inspectTimeout time.Duration
	stopCh         chan struct{}
	doneCh         chan struct{}
	cleanupOnce    sync.Once
}

// Provision loads the configured lists and prepares the filter.
func (c *Config) Provision(ctx caddy.Context) error {
	return c.provision(ctx.Logger())
}

func (c *Config) provision(logger *zap.Logger) error {
	if logger == nil {
		logger = zap.NewNop()
	}

	mode, err := parseMode(c.Mode)
	if err != nil {
		return fmt.Errorf("ip_guard: %w", err)
	}
	if len(c.Files) == 0 {
		return errors.New("ip_guard: at least one file is required")
	}

	files := make([]string, 0, len(c.Files))
	for _, file := range c.Files {
		file = strings.TrimSpace(file)
		if file == "" {
			return errors.New("ip_guard: file paths must not be empty")
		}
		files = append(files, file)
	}

	ports, err := parsePorts(c.Ports)
	if err != nil {
		return fmt.Errorf("ip_guard: %w", err)
	}
	domains, err := parseDomains(c.Domains)
	if err != nil {
		return fmt.Errorf("ip_guard: %w", err)
	}

	inspectTimeout := time.Duration(c.InspectTimeout)
	if inspectTimeout < 0 {
		return errors.New("ip_guard: inspect_timeout must not be negative")
	}
	if inspectTimeout == 0 {
		inspectTimeout = defaultInspectTimeout
	}

	refresh := time.Duration(c.RefreshInterval)
	if refresh < 0 {
		return errors.New("ip_guard: refresh_interval must not be negative")
	}

	allowLoopback := c.AllowLoopback

	set, stamps, err := loadPrefixSets(files)
	if err != nil {
		return err
	}

	c.mode = mode
	c.files = files
	c.ports = ports
	c.domains = domains
	c.inspectTimeout = inspectTimeout
	c.refresh = refresh
	c.allowLoopback = allowLoopback
	c.logger = logger
	c.prefixes.Store(set)
	c.warnIfEmptyAllowList(set)

	logger.Debug("ip_guard provisioned",
		zap.String("mode", mode.String()),
		zap.Int("files", len(files)),
		zap.Int("prefixes", set.count),
		zap.Bool("port_scope", len(ports) > 0),
		zap.Bool("domain_scope", domains.configured()),
		zap.Bool("allow_loopback", allowLoopback),
	)

	if refresh > 0 {
		c.startWatcher(stamps)
	}

	return nil
}

// Cleanup stops the optional list refresh goroutine.
func (c *Config) Cleanup() error {
	c.cleanupOnce.Do(func() {
		if c.stopCh != nil {
			close(c.stopCh)
			<-c.doneCh
		}
	})
	return nil
}

func (c *Config) startWatcher(stamps []fileStamp) {
	stop := make(chan struct{})
	done := make(chan struct{})
	c.stopCh = stop
	c.doneCh = done
	go c.watch(stamps, stop, done)
}

func (c *Config) watch(stamps []fileStamp, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)

	ticker := time.NewTicker(c.refresh)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			changed, err := filesChanged(c.files, stamps)
			if err != nil {
				c.logger.Error("ip_guard: failed to check IP list files; keeping previous lists", zap.Error(err))
				continue
			}
			if !changed {
				continue
			}
			set, newStamps, err := loadPrefixSets(c.files)
			if err != nil {
				c.logger.Error("ip_guard: failed to reload IP list files; keeping previous lists", zap.Error(err))
				continue
			}
			c.prefixes.Store(set)
			stamps = newStamps
			c.logger.Info("ip_guard: reloaded IP list files", zap.Int("prefixes", set.count))
			c.warnIfEmptyAllowList(set)
		}
	}
}

func (c *Config) warnIfEmptyAllowList(set *prefixSet) {
	if c.mode != modeAllow || set == nil || set.count != 0 || c.logger == nil {
		return
	}
	if c.allowLoopback {
		c.logger.Warn("ip_guard: allow list is empty; every in-scope non-loopback connection will be rejected")
		return
	}
	c.logger.Warn("ip_guard: allow list is empty; every in-scope connection will be rejected")
}

// UnmarshalCaddyfile parses the following syntax:
//
//	ip_guard {
//		mode <allow|deny>
//		file <path...>
//		port <port|start-end...>
//		domain <hostname...>
//		allow_loopback [true|false]
//		refresh_interval <duration>
//		inspect_timeout <duration>
//	}
//
// The file, port, and domain directives may be repeated and accept multiple
// arguments. Their plural forms (files, ports, domains) are also accepted.
// A bare allow_loopback directive is equivalent to allow_loopback true.
func (c *Config) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume wrapper name

	if d.NextArg() {
		return d.ArgErr()
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch strings.ToLower(d.Val()) {
		case "mode":
			if !d.NextArg() {
				return d.ArgErr()
			}
			c.Mode = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}

		case "allow_loopback":
			allowLoopback := true
			if d.NextArg() {
				value, err := strconv.ParseBool(d.Val())
				if err != nil {
					return d.Errf("parsing allow_loopback boolean %q: %v", d.Val(), err)
				}
				allowLoopback = value
				if d.NextArg() {
					return d.ArgErr()
				}
			}
			c.AllowLoopback = allowLoopback

		case "file", "files":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			c.Files = append(c.Files, args...)

		case "port", "ports":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			c.Ports = append(c.Ports, args...)

		case "domain", "domains":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			c.Domains = append(c.Domains, args...)

		case "refresh_interval", "refresh":
			duration, err := parseDurationArg(d)
			if err != nil {
				return err
			}
			c.RefreshInterval = duration

		case "inspect_timeout":
			duration, err := parseDurationArg(d)
			if err != nil {
				return err
			}
			c.InspectTimeout = duration

		default:
			return d.Errf("unrecognized ip_guard subdirective %q", d.Val())
		}
	}

	return nil
}

func parseDurationArg(d *caddyfile.Dispenser) (caddy.Duration, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	duration, err := caddy.ParseDuration(d.Val())
	if err != nil {
		return 0, d.Errf("parsing duration %q: %v", d.Val(), err)
	}
	if d.NextArg() {
		return 0, d.ArgErr()
	}
	return caddy.Duration(duration), nil
}

// Interface guards for the shared configuration's Caddyfile and lifecycle
// methods. The module implementations themselves are guarded in ipguard.go.
var (
	_ caddy.Provisioner     = (*Config)(nil)
	_ caddy.CleanerUpper    = (*Config)(nil)
	_ caddyfile.Unmarshaler = (*Config)(nil)
)
