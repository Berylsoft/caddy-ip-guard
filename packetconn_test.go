package ipguard

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestPacketConnWrapper(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mode          string
		content       string
		usePort       bool
		portMatches   bool
		domains       []string
		allowLoopback bool
		wantReply     bool
	}{
		{
			name:    "deny list drops all scopes",
			mode:    "deny",
			content: "127.0.0.1\n",
		},
		{
			name:    "allow list drops unlisted peer",
			mode:    "allow",
			content: "192.0.2.1\n",
		},
		{
			name:      "allow list passes listed peer",
			mode:      "allow",
			content:   "127.0.0.1\n",
			wantReply: true,
		},
		{
			name:          "allow list passes loopback when enabled",
			mode:          "allow",
			content:       "192.0.2.1\n",
			allowLoopback: true,
			wantReply:     true,
		},
		{
			name:        "deny list respects port scope",
			mode:        "deny",
			content:     "127.0.0.1\n",
			usePort:     true,
			portMatches: false,
			wantReply:   true,
		},
		{
			name:        "deny list matches port scope",
			mode:        "deny",
			content:     "127.0.0.1\n",
			usePort:     true,
			portMatches: true,
		},
		{
			name:    "domain scope fails closed for QUIC",
			mode:    "deny",
			content: "127.0.0.1\n",
			domains: []string{"admin.example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeListFile(t, tc.content)
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen UDP: %v", err)
			}
			udpAddr := pc.LocalAddr().(*net.UDPAddr)

			var ports []string
			if tc.usePort {
				port := udpAddr.Port
				if !tc.portMatches {
					port++
					if port > 65535 {
						port -= 2
					}
				}
				ports = []string{strconv.Itoa(port)}
			}
			wrapper := newPacketWrapperWithLoopback(t, tc.mode, []string{path}, ports, tc.domains, tc.allowLoopback)
			filtered := wrapper.WrapPacketConn(pc)

			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				buf := make([]byte, 64)
				for {
					n, addr, err := filtered.ReadFrom(buf)
					if err != nil {
						return
					}
					reply := append([]byte("echo:"), buf[:n]...)
					if _, err := filtered.WriteTo(reply, addr); err != nil {
						return
					}
				}
			}()
			defer func() {
				_ = filtered.Close()
				select {
				case <-serverDone:
				case <-time.After(2 * time.Second):
					t.Error("UDP server loop did not stop after Close")
				}
			}()

			client, err := net.DialUDP("udp4", nil, udpAddr)
			if err != nil {
				t.Fatalf("dial UDP: %v", err)
			}
			defer func() { _ = client.Close() }()

			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatalf("write UDP packet: %v", err)
			}

			if tc.wantReply {
				_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 64)
				n, err := client.Read(buf)
				if err != nil {
					t.Fatalf("reading UDP reply: %v", err)
				}
				if got := string(buf[:n]); got != "echo:ping" {
					t.Fatalf("UDP reply = %q, want %q", got, "echo:ping")
				}
				return
			}

			_ = client.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, err := client.Read(make([]byte, 64))
			if err == nil {
				t.Fatalf("received %d bytes for a packet that should have been dropped", n)
			}
		})
	}
}
