package ipguard

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSniffDomainHTTP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request string
		want    string
		ok      bool
	}{
		{
			name:    "host header with port",
			request: "GET / HTTP/1.1\r\nHost: Example.COM:8443\r\n\r\n",
			want:    "example.com",
			ok:      true,
		},
		{
			name:    "host header later and lowercase",
			request: "POST /submit HTTP/1.1\r\nUser-Agent: test\r\nhost: api.example.com.\r\n\r\n",
			want:    "api.example.com",
			ok:      true,
		},
		{
			name:    "http 1.0",
			request: "GET / HTTP/1.0\r\nHost: old.example.com\r\n\r\n",
			want:    "old.example.com",
			ok:      true,
		},
		{
			name:    "missing host",
			request: "GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
			ok:      false,
		},
		{
			name:    "http 2 cleartext preface",
			request: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
			ok:      false,
		},
		{
			name:    "malformed request line",
			request: "GET /only-two-fields\r\nHost: example.com\r\n\r\n",
			ok:      false,
		},
		{
			name:    "wildcard in host header",
			request: "GET / HTTP/1.1\r\nHost: *.example.com\r\n\r\n",
			ok:      false,
		},
		{
			name:    "non HTTP bytes",
			request: "hello there\r\n",
			ok:      false,
		},
		{
			name:    "host after a header longer than the buffer",
			request: "GET / HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", 6000) + "\r\nHost: long.example.com\r\n\r\n",
			want:    "long.example.com",
			ok:      true,
		},
		{
			name:    "request line over the limit",
			request: "GET /" + strings.Repeat("a", 9000) + " HTTP/1.1\r\nHost: example.com\r\n\r\n",
			ok:      false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sniffDomain(bufio.NewReader(bytes.NewReader([]byte(tc.request))))
			if got != tc.want || ok != tc.ok {
				t.Fatalf("sniffDomain() = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestSniffDomainTLS(t *testing.T) {
	t.Run("sni present", func(t *testing.T) {
		hello := captureClientHello(t, "admin.example.com")
		got, ok := sniffDomain(bufio.NewReader(bytes.NewReader(hello)))
		if !ok || got != "admin.example.com" {
			t.Fatalf("sniffDomain() = %q, %v; want admin.example.com, true", got, ok)
		}
	})

	t.Run("no sni", func(t *testing.T) {
		hello := captureClientHello(t, "")
		if got, ok := sniffDomain(bufio.NewReader(bytes.NewReader(hello))); ok {
			t.Fatalf("sniffDomain() = %q, true; want no domain", got)
		}
	})

	t.Run("fragmented handshake", func(t *testing.T) {
		hello := captureClientHello(t, "fragmented.example.com")
		handshake := tlsRecordPayload(t, hello)
		cut := len(handshake) / 2
		first := buildTLSHandshakeRecord(handshake[:cut])
		second := buildTLSHandshakeRecord(handshake[cut:])
		stream := append(first, second...)

		got, ok := sniffDomain(bufio.NewReader(bytes.NewReader(stream)))
		if !ok || got != "fragmented.example.com" {
			t.Fatalf("sniffDomain() = %q, %v; want fragmented.example.com, true", got, ok)
		}
	})

	t.Run("replayed stream keeps every byte", func(t *testing.T) {
		hello := captureClientHello(t, "replay.example.com")
		cfg := newTestConfig(t, "allow", []string{writeListFile(t, "192.0.2.1\n")}, nil, []string{"admin.example.com"})
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()

		ic := newInspectConn(server, cfg, netip.MustParseAddr("192.0.2.1"), 443, true)
		go func() {
			_, _ = client.Write(hello)
			_ = client.Close()
		}()

		got, err := io.ReadAll(ic)
		if err != nil {
			t.Fatalf("reading replayed ClientHello: %v", err)
		}
		if !bytes.Equal(got, hello) {
			t.Fatalf("replayed bytes differ from the original ClientHello (%d vs %d bytes)", len(got), len(hello))
		}
	})
}

func TestSniffDomainMalformedTLS(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "truncated record header", data: []byte{0x16, 0x03, 0x03}},
		{name: "not a handshake record", data: []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}},
		{name: "empty record", data: []byte{0x16, 0x03, 0x03, 0x00, 0x00}},
		{name: "record version out of range", data: []byte{0x16, 0x03, 0x09, 0x00, 0x01, 0x01}},
		{name: "record length larger than record", data: []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x00, 0x00}},
		{name: "not a ClientHello", data: []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}},
		{name: "tiny ClientHello", data: []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := sniffDomain(bufio.NewReader(bytes.NewReader(tc.data))); ok {
				t.Fatalf("sniffDomain() = %q, true; want false", got)
			}
		})
	}
}

func TestSniffDomainTimeout(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	cfg := newTestConfig(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	cfg.inspectTimeout = 40 * time.Millisecond

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()

	ic := newInspectConn(server, cfg, netip.MustParseAddr("192.0.2.1"), 443, true)
	start := time.Now()
	n, err := ic.Read(make([]byte, 1))
	elapsed := time.Since(start)
	if n != 0 || err != io.EOF {
		t.Fatalf("Read() = %d, %v; want 0, EOF", n, err)
	}
	if elapsed < 20*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("inspection timeout returned after %v", elapsed)
	}

	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := client.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("client Read() = %d, %v; want no data and an error", n, err)
	}
}

func TestInspectionKeepsCaddyDeadline(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	cfg := newTestConfig(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	cfg.inspectTimeout = 5 * time.Second

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()

	if err := server.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("setting Caddy-like deadline: %v", err)
	}
	ic := newInspectConn(server, cfg, netip.MustParseAddr("192.0.2.1"), 443, true)
	start := time.Now()
	n, err := ic.Read(make([]byte, 1))
	elapsed := time.Since(start)
	if n != 0 || err != io.EOF {
		t.Fatalf("Read() = %d, %v; want 0, EOF", n, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Caddy deadline was not honored; inspection returned after %v", elapsed)
	}
}

func TestInspectConnDomainScope(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	cfg := newTestConfig(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	peer := netip.MustParseAddr("192.0.2.1")

	t.Run("domain outside scope is replayed verbatim", func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()

		request := "GET / HTTP/1.1\r\nHost: public.example.com\r\n\r\nbody-bytes"
		ic := newInspectConn(server, cfg, peer, 443, true)
		go func() {
			_, _ = io.WriteString(client, request)
			_ = client.Close()
		}()

		got, err := io.ReadAll(ic)
		if err != nil {
			t.Fatalf("reading replayed request: %v", err)
		}
		if string(got) != request {
			t.Fatalf("replayed request = %q, want %q", got, request)
		}
	})

	t.Run("domain inside scope is closed silently", func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()

		request := "GET / HTTP/1.1\r\nHost: admin.example.com\r\n\r\n"
		ic := newInspectConn(server, cfg, peer, 443, true)
		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_, _ = io.WriteString(client, request)
		}()

		n, err := ic.Read(make([]byte, 1))
		if n != 0 || err != io.EOF {
			t.Fatalf("Read() = %d, %v; want 0, EOF", n, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := client.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("client Read() = %d, %v; want no data and an error", n, err)
		}
		<-writeDone
	})

	t.Run("unknown protocol is closed silently", func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()

		ic := newInspectConn(server, cfg, peer, 443, true)
		go func() {
			_, _ = io.WriteString(client, "hello, something unusual")
		}()

		n, err := ic.Read(make([]byte, 1))
		if n != 0 || err != io.EOF {
			t.Fatalf("Read() = %d, %v; want 0, EOF", n, err)
		}
	})
}

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()

	client, server := net.Pipe()
	done := make(chan struct{}, 1)
	go func() {
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		tlsClient := tls.Client(client, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // only a ClientHello is captured
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
		})
		_ = tlsClient.Handshake()
		done <- struct{}{}
	}()

	var record []byte
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatalf("reading ClientHello record header: %v", err)
	}
	if header[0] != 0x16 {
		t.Fatalf("first TLS record type = %d, want handshake", header[0])
	}
	payload := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, payload); err != nil {
		t.Fatalf("reading ClientHello record payload: %v", err)
	}
	record = append(record, header...)
	record = append(record, payload...)

	_ = server.Close()
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TLS client did not exit after its ClientHello was captured")
	}

	return record
}

func tlsRecordPayload(t *testing.T, record []byte) []byte {
	t.Helper()
	if len(record) < 5 {
		t.Fatalf("TLS record too short: %d bytes", len(record))
	}
	length := int(record[3])<<8 | int(record[4])
	if length > len(record)-5 {
		t.Fatalf("TLS record length %d exceeds captured bytes %d", length, len(record)-5)
	}
	return record[5 : 5+length]
}

func buildTLSHandshakeRecord(payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x03
	record[3] = byte(len(payload) >> 8)
	record[4] = byte(len(payload))
	copy(record[5:], payload)
	return record
}
