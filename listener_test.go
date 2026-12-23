package ipguard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type acceptResult struct {
	conn net.Conn
	err  error
}

func acceptAsync(ln net.Listener) <-chan acceptResult {
	results := make(chan acceptResult, 1)
	go func() {
		conn, err := ln.Accept()
		results <- acceptResult{conn: conn, err: err}
	}()
	return results
}

func TestListenerRejectsImmediately(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		content string
	}{
		{name: "listed peer in deny mode", mode: "deny", content: "127.0.0.1\n"},
		{name: "unlisted peer in allow mode", mode: "allow", content: "192.0.2.1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeListFile(t, tc.content)
			wrapper := newListenerWrapper(t, tc.mode, []string{path}, nil, nil)

			base, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = base.Close() }()
			filtered := wrapper.WrapListener(base)
			results := acceptAsync(filtered)

			client, err := net.DialTimeout("tcp", base.Addr().String(), time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = client.Close() }()
			if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("setting deadline: %v", err)
			}
			n, readErr := client.Read(make([]byte, 1))
			if n != 0 {
				t.Fatalf("received %d bytes from a rejected connection", n)
			}
			if readErr == nil {
				t.Fatal("expected the connection to be closed")
			}

			select {
			case result := <-results:
				if result.err != nil {
					t.Fatalf("Accept returned an error instead of waiting for the next connection: %v", result.err)
				}
				_ = result.conn.Close()
				t.Fatal("rejected connection was returned by Accept")
			case <-time.After(100 * time.Millisecond):
			}

			_ = base.Close()
			select {
			case result := <-results:
				if result.err == nil {
					_ = result.conn.Close()
					t.Fatal("Accept returned a connection after the listener was closed")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Accept did not return after the listener was closed")
			}
		})
	}
}

func TestListenerPortScope(t *testing.T) {
	path := writeListFile(t, "127.0.0.1\n")

	t.Run("matching local port rejects", func(t *testing.T) {
		base, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = base.Close() }()
		port := base.Addr().(*net.TCPAddr).Port

		wrapper := newListenerWrapper(t, "deny", []string{path}, []string{strconv.Itoa(port)}, nil)
		filtered := wrapper.WrapListener(base)
		results := acceptAsync(filtered)

		client, err := net.DialTimeout("tcp", base.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = client.Close() }()
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := client.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("client Read() = %d, %v; want no data and a closed connection", n, err)
		}
		select {
		case result := <-results:
			if result.err == nil {
				_ = result.conn.Close()
				t.Fatal("connection on the scoped port was not rejected")
			}
		case <-time.After(100 * time.Millisecond):
		}

		_ = base.Close()
		select {
		case <-results:
		case <-time.After(2 * time.Second):
			t.Fatal("Accept did not return after the listener was closed")
		}
	})

	t.Run("other local port passes", func(t *testing.T) {
		base, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = base.Close() }()
		port := base.Addr().(*net.TCPAddr).Port
		otherPort := port + 1
		if otherPort > 65535 {
			otherPort = port - 1
		}

		wrapper := newListenerWrapper(t, "deny", []string{path}, []string{strconv.Itoa(otherPort)}, nil)
		filtered := wrapper.WrapListener(base)
		results := acceptAsync(filtered)

		client, err := net.DialTimeout("tcp", base.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = client.Close() }()

		select {
		case result := <-results:
			if result.err != nil {
				t.Fatalf("Accept: %v", result.err)
			}
			_ = result.conn.Close()
		case <-time.After(2 * time.Second):
			t.Fatal("connection outside the port scope was not accepted")
		}
	})
}

func TestListenerInspectionDoesNotBlockAccept(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	wrapper := newListenerWrapper(t, "allow", []string{path}, nil, []string{"admin.example.com"})

	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = base.Close() }()
	filtered := wrapper.WrapListener(base)
	results := acceptAsync(filtered)

	client, err := net.DialTimeout("tcp", base.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	select {
	case result := <-results:
		if result.err != nil {
			t.Fatalf("Accept: %v", result.err)
		}
		defer func() { _ = result.conn.Close() }()
		if _, ok := result.conn.(*inspectConn); !ok {
			t.Fatalf("Accept returned %T, want *inspectConn", result.conn)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Accept blocked while a client had not sent any data")
	}
}

func TestHTTPServerAllowsLoopbackWhenEnabled(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	wrapper := newListenerWrapperWithLoopback(t, "allow", []string{path}, nil, nil, true)
	address := startHTTPServer(t, wrapper, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "loopback-ok")
	}), nil)

	response := rawHTTPRequest(t, address, "GET / HTTP/1.1\r\nHost: public.example.com\r\nConnection: close\r\n\r\n")
	if !strings.Contains(string(response), "200 OK") || !strings.Contains(string(response), "loopback-ok") {
		t.Fatalf("loopback client was not allowed: %q", response)
	}
}

func TestHTTPServerDomainScope(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	wrapper := newListenerWrapper(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	address := startHTTPServer(t, wrapper, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "public-ok")
	}), nil)

	blocked := rawHTTPRequest(t, address, "GET / HTTP/1.1\r\nHost: admin.example.com\r\nConnection: close\r\n\r\n")
	if len(blocked) != 0 {
		t.Fatalf("blocked request received a response: %q", blocked)
	}

	allowed := rawHTTPRequest(t, address, "GET / HTTP/1.1\r\nHost: public.example.com\r\nConnection: close\r\n\r\n")
	if !strings.Contains(string(allowed), "200 OK") || !strings.Contains(string(allowed), "public-ok") {
		t.Fatalf("request outside the domain scope was not served normally: %q", allowed)
	}
}

func TestHTTPServerTLSDomainScope(t *testing.T) {
	path := writeListFile(t, "192.0.2.1\n")
	wrapper := newListenerWrapper(t, "allow", []string{path}, nil, []string{"admin.example.com"})
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{selfSignedCertificate(t, "public.example.com")},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	address := startHTTPServer(t, wrapper, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "public-ok")
	}), tlsConfig)

	t.Run("matching SNI receives no bytes", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))

		counting := &countingConn{Conn: raw}
		client := tls.Client(counting, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
			ServerName:         "admin.example.com",
			NextProtos:         []string{"http/1.1"},
			MinVersion:         tls.VersionTLS12,
		})
		if err := client.Handshake(); err == nil {
			t.Fatal("TLS handshake succeeded for a domain inside the scope")
		}
		if got := counting.bytesRead.Load(); got != 0 {
			t.Fatalf("TLS client received %d bytes from a rejected connection", got)
		}
	})

	t.Run("SNI outside scope is served", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))

		client := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
			ServerName:         "public.example.com",
			NextProtos:         []string{"http/1.1"},
			MinVersion:         tls.VersionTLS12,
		})
		if err := client.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: public.example.com\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("writing request: %v", err)
		}
		response, err := io.ReadAll(client)
		if err != nil {
			t.Fatalf("reading response: %v", err)
		}
		if !strings.Contains(string(response), "200 OK") || !strings.Contains(string(response), "public-ok") {
			t.Fatalf("unexpected TLS response: %q", response)
		}
	})
}

func startHTTPServer(t *testing.T, wrapper *ListenerWrapper, handler http.Handler, tlsConfig *tls.Config) string {
	t.Helper()

	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener := wrapper.WrapListener(base)
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}

	server := &http.Server{
		Handler:  handler,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("closing test HTTP server: %v", err)
		}
	})
	return base.Addr().String()
}

func rawHTTPRequest(t *testing.T, address, request string) []byte {
	t.Helper()

	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	_, _ = io.WriteString(conn, request)
	response, _ := io.ReadAll(conn)
	return response
}

type countingConn struct {
	net.Conn
	bytesRead atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytesRead.Add(int64(n))
	return n, err
}

func selfSignedCertificate(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}
