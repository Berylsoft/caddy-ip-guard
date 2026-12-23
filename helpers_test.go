package ipguard

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func writeListFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.cidrs")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing test list: %v", err)
	}
	return path
}

func writeFileForTest(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

func provisionConfig(t *testing.T, cfg *Config) *Config {
	t.Helper()
	if err := cfg.provision(zap.NewNop()); err != nil {
		t.Fatalf("provisioning config: %v", err)
	}
	t.Cleanup(func() {
		if err := cfg.Cleanup(); err != nil {
			t.Errorf("cleaning up config: %v", err)
		}
	})
	return cfg
}

func newTestConfig(t *testing.T, mode string, files, ports, domains []string) *Config {
	t.Helper()
	return provisionConfig(t, &Config{
		Mode:    mode,
		Files:   files,
		Ports:   ports,
		Domains: domains,
	})
}

func newListenerWrapper(t *testing.T, mode string, files, ports, domains []string) *ListenerWrapper {
	t.Helper()
	return newListenerWrapperWithLoopback(t, mode, files, ports, domains, false)
}

func newListenerWrapperWithLoopback(t *testing.T, mode string, files, ports, domains []string, allowLoopback bool) *ListenerWrapper {
	t.Helper()
	wrapper := &ListenerWrapper{}
	wrapper.Mode = mode
	wrapper.Files = files
	wrapper.Ports = ports
	wrapper.Domains = domains
	wrapper.AllowLoopback = allowLoopback
	if err := wrapper.provision(zap.NewNop()); err != nil {
		t.Fatalf("provisioning listener wrapper: %v", err)
	}
	t.Cleanup(func() {
		if err := wrapper.Cleanup(); err != nil {
			t.Errorf("cleaning up listener wrapper: %v", err)
		}
	})
	return wrapper
}

func newPacketWrapperWithLoopback(t *testing.T, mode string, files, ports, domains []string, allowLoopback bool) *PacketConnWrapper {
	t.Helper()
	wrapper := &PacketConnWrapper{}
	wrapper.Mode = mode
	wrapper.Files = files
	wrapper.Ports = ports
	wrapper.Domains = domains
	wrapper.AllowLoopback = allowLoopback
	if err := wrapper.provision(zap.NewNop()); err != nil {
		t.Fatalf("provisioning packet wrapper: %v", err)
	}
	t.Cleanup(func() {
		if err := wrapper.Cleanup(); err != nil {
			t.Errorf("cleaning up packet wrapper: %v", err)
		}
	})
	return wrapper
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition was not met before the timeout")
}
