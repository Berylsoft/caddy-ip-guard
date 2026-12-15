package ipguard

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

const (
	sniffBufferSize     = 4096
	maxHTTPRequestLine  = 8 << 10
	maxHTTPHeaderBytes  = 64 << 10
	maxTLSRecordSize    = 16 << 10
	maxTLSHandshakeSize = 64 << 10
)

var (
	errNotClientHello = errors.New("not a TLS ClientHello")
	errLineTooLong    = errors.New("HTTP line too long")
)

// recordingReader records every byte read from the wrapped reader. The
// recorded bytes are replayed to Caddy after inspection; this is essential
// because the sniffer consumes bytes from the same stream.
type recordingReader struct {
	r    io.Reader
	data []byte
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.data = append(r.data, p[:n]...)
	}
	return n, err
}

// sniffDomainWithTimeout determines the requested domain from a TLS
// ClientHello's SNI extension or a plaintext HTTP/1.x Host header. It returns
// all bytes read from conn so they can be replayed to Caddy.
//
// The timeout is implemented with a timer that sets an expired read deadline
// only if it fires. Connections that are inspected quickly therefore keep any
// read deadline that Caddy itself already installed. When the timer fires, the
// rule is applied conservatively and the connection is rejected.
func sniffDomainWithTimeout(conn net.Conn, timeout time.Duration) (domain string, known, timedOut bool, replay []byte) {
	if timeout <= 0 {
		timeout = defaultInspectTimeout
	}

	recorded := &recordingReader{r: conn}
	br := bufio.NewReaderSize(recorded, sniffBufferSize)

	var fired atomic.Bool
	done := make(chan struct{})
	timer := time.AfterFunc(timeout, func() {
		fired.Store(true)
		_ = conn.SetReadDeadline(time.Now())
		close(done)
	})

	domain, known = sniffDomain(br)
	if !timer.Stop() {
		<-done
		return "", false, true, nil
	}
	if fired.Load() {
		return "", false, true, nil
	}
	return domain, known, false, recorded.data
}

// sniffDomain returns the raw hostname from a TLS ClientHello or an HTTP/1.x
// Host header. The boolean is false when the protocol is unsupported, the
// message is malformed, or no hostname is present.
func sniffDomain(br *bufio.Reader) (string, bool) {
	first, err := br.Peek(1)
	if err != nil {
		return "", false
	}

	var (
		raw    string
		parsed bool
	)
	switch {
	case first[0] == 0x16: // TLS handshake record
		raw, parsed = sniffTLS(br)
	case first[0] >= 'A' && first[0] <= 'Z':
		raw, parsed = sniffHTTP(br)
	default:
		return "", false
	}
	if !parsed {
		return "", false
	}
	return normalizeObservedHost(raw)
}

func sniffTLS(br *bufio.Reader) (string, bool) {
	clientHello, err := readClientHello(br)
	if err != nil {
		return "", false
	}
	return clientHelloServerName(clientHello)
}

// readClientHello reads complete TLS handshake records until the first
// ClientHello handshake message is complete. Clients may split a handshake
// message across records.
func readClientHello(br *bufio.Reader) ([]byte, error) {
	var (
		handshake []byte
		need      = -1
	)

	for {
		if need >= 0 && len(handshake) >= need {
			return handshake[:need], nil
		}

		var header [5]byte
		if _, err := io.ReadFull(br, header[:]); err != nil {
			return nil, err
		}
		// Handshake records only. The legacy record version must be TLS-like.
		if header[0] != 0x16 || header[1] != 0x03 || header[2] > 0x04 {
			return nil, errNotClientHello
		}
		recordLen := int(header[3])<<8 | int(header[4])
		if recordLen == 0 || recordLen > maxTLSRecordSize {
			return nil, errNotClientHello
		}
		if len(handshake) > (4+maxTLSHandshakeSize)-recordLen {
			return nil, errNotClientHello
		}

		start := len(handshake)
		handshake = append(handshake, make([]byte, recordLen)...)
		if _, err := io.ReadFull(br, handshake[start:]); err != nil {
			return nil, err
		}

		if need < 0 && len(handshake) >= 4 {
			if handshake[0] != 0x01 { // ClientHello
				return nil, errNotClientHello
			}
			messageLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if messageLen > maxTLSHandshakeSize {
				return nil, errNotClientHello
			}
			need = 4 + messageLen
		}
	}
}

// clientHelloServerName extracts the host_name from the SNI extension of a
// ClientHello message. All indexing is bounds-checked so malformed input is
// rejected rather than causing a panic.
func clientHelloServerName(handshake []byte) (string, bool) {
	if len(handshake) < 4 || handshake[0] != 0x01 {
		return "", false
	}
	bodyLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if bodyLen > len(handshake)-4 {
		return "", false
	}
	body := handshake[4 : 4+bodyLen]

	// legacy_version (2) + random (32) + session_id length (1)
	if len(body) < 2+32+1 {
		return "", false
	}
	pos := 2 + 32
	sessionIDLen := int(body[pos])
	pos++
	if sessionIDLen > len(body)-pos {
		return "", false
	}
	pos += sessionIDLen

	// cipher_suites
	if len(body)-pos < 2 {
		return "", false
	}
	cipherSuitesLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	if cipherSuitesLen < 2 || cipherSuitesLen%2 != 0 || cipherSuitesLen > len(body)-pos {
		return "", false
	}
	pos += cipherSuitesLen

	// compression_methods
	if len(body)-pos < 1 {
		return "", false
	}
	compressionLen := int(body[pos])
	pos++
	if compressionLen < 1 || compressionLen > len(body)-pos {
		return "", false
	}
	pos += compressionLen

	// extensions
	if len(body)-pos < 2 {
		return "", false
	}
	extensionsLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	if extensionsLen > len(body)-pos {
		return "", false
	}
	end := pos + extensionsLen

	for pos < end {
		if end-pos < 4 {
			return "", false
		}
		extensionType := int(body[pos])<<8 | int(body[pos+1])
		extensionLen := int(body[pos+2])<<8 | int(body[pos+3])
		pos += 4
		if extensionLen > end-pos {
			return "", false
		}
		if extensionType == 0 {
			return parseServerNameExtension(body[pos : pos+extensionLen])
		}
		pos += extensionLen
	}

	return "", false
}

func parseServerNameExtension(extension []byte) (string, bool) {
	if len(extension) < 2 {
		return "", false
	}
	listLen := int(extension[0])<<8 | int(extension[1])
	if listLen > len(extension)-2 {
		return "", false
	}
	end := 2 + listLen

	for pos := 2; pos < end; {
		if end-pos < 3 {
			return "", false
		}
		nameType := extension[pos]
		nameLen := int(extension[pos+1])<<8 | int(extension[pos+2])
		pos += 3
		if nameLen == 0 || nameLen > end-pos {
			return "", false
		}
		name := extension[pos : pos+nameLen]
		pos += nameLen
		if nameType == 0 {
			return string(name), true
		}
	}

	return "", false
}

// sniffHTTP parses only as much of an HTTP/1.x request as is needed to find
// the Host header. It does not consume the request body.
func sniffHTTP(br *bufio.Reader) (string, bool) {
	requestLine, err := readLineLimited(br, maxHTTPRequestLine)
	if err != nil {
		return "", false
	}
	requestLine = trimLineEnding(requestLine)
	fields := strings.Fields(string(requestLine))
	if len(fields) != 3 {
		return "", false
	}
	if fields[2] != "HTTP/1.1" && fields[2] != "HTTP/1.0" {
		return "", false
	}

	total := len(requestLine)
	for {
		line, err := readLineLimited(br, maxHTTPHeaderBytes)
		if err != nil {
			return "", false
		}
		total += len(line)
		if total > maxHTTPHeaderBytes {
			return "", false
		}
		line = trimLineEnding(line)
		if len(line) == 0 {
			return "", false
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", false
		}

		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return "", false
		}
		if strings.EqualFold(strings.TrimSpace(string(line[:colon])), "host") {
			host := strings.TrimSpace(string(line[colon+1:]))
			if host == "" {
				return "", false
			}
			return host, true
		}
	}
}

func readLineLimited(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		fragment, err := br.ReadSlice('\n')
		if len(line)+len(fragment) > limit {
			return nil, errLineTooLong
		}
		line = append(line, fragment...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return line, nil
	}
}

func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	return line
}
