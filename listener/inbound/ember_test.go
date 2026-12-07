package inbound_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testInboundEmber(t *testing.T, inboundOptions inbound.EmberOption, outboundOptions outbound.EmberOption) {
	t.Parallel()
	inboundOptions.BaseOption = inbound.BaseOption{
		NameStr: "ember_inbound",
		Listen:  "127.0.0.1",
		Port:    "0",
	}
	in, err := inbound.NewEmber(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()

	err = in.Listen(tunnel)
	if !assert.NoError(t, err) {
		return
	}
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Name = "ember_outbound"
	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.UDP = true
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel

	out, err := outbound.NewEmber(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	tunnel.DoTest(t, out)
}

func testInboundEmberUTLS(t *testing.T, inboundOptions inbound.EmberOption, outboundOptions outbound.EmberOption) {
	t.Parallel()
	t.Run("Conn", func(t *testing.T) {
		inOpts, outOpts := inboundOptions, outboundOptions
		testInboundEmber(t, inOpts, outOpts)
	})
	t.Run("UConn", func(t *testing.T) {
		inOpts, outOpts := inboundOptions, outboundOptions
		outOpts.ClientFingerprint = "chrome"
		testInboundEmber(t, inOpts, outOpts)
	})
}

func TestInboundEmber_JLS(t *testing.T) {
	const username = "ember-jls-user"
	const password = "ember-jls-password"
	inboundOptions := inbound.EmberOption{
		JLSConfig: inbound.JLSConfig{
			Enable: true,
			Users:  []inbound.JLSUser{{Username: username, Password: password}},
			SNI:    realityDest,
			Dest:   net.JoinHostPort(realityDest, "443"),
		},
	}
	outboundOptions := outbound.EmberOption{
		SNI:     realityDest,
		JLSOpts: outbound.JLSOptions{Username: username, Password: password},
	}
	testInboundEmberUTLS(t, inboundOptions, outboundOptions)
}

func TestInboundEmber_JLS_BoundedWindow(t *testing.T) {
	const username = "ember-bounded-user"
	const password = "ember-bounded-password"
	inboundOptions := inbound.EmberOption{
		JLSConfig: inbound.JLSConfig{
			Enable: true,
			Users:  []inbound.JLSUser{{Username: username, Password: password}},
			SNI:    realityDest,
			Dest:   net.JoinHostPort(realityDest, "443"),
		},
		MemoryProfile: "server",
		MaxWindowKiB:  1024,
		MaxTunnels:    8,
	}
	outboundOptions := outbound.EmberOption{
		SNI:           realityDest,
		JLSOpts:       outbound.JLSOptions{Username: username, Password: password},
		MemoryProfile: "auto",
		MaxWindowKiB:  1024,
		MinTunnels:    2,
		MaxTunnels:    4,
	}
	testInboundEmberUTLS(t, inboundOptions, outboundOptions)
}

func TestInboundEmber_JLS_AuthReject(t *testing.T) {
	t.Parallel()
	inOpts := inbound.EmberOption{
		BaseOption: inbound.BaseOption{
			NameStr: "ember_auth_reject",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		JLSConfig: inbound.JLSConfig{
			Enable: true,
			Users:  []inbound.JLSUser{{Username: "valid-user", Password: "valid-password"}},
			SNI:    realityDest,
			Dest:   net.JoinHostPort(realityDest, "443"),
		},
	}
	in, err := inbound.NewEmber(&inOpts)
	require.NoError(t, err)

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	require.NoError(t, in.Listen(tunnel))
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)

	badOutOpts := outbound.EmberOption{
		Name:    "ember_bad_auth",
		Server:  addrPort.Addr().String(),
		Port:    int(addrPort.Port()),
		SNI:     realityDest,
		JLSOpts: outbound.JLSOptions{Username: "valid-user", Password: "wrong-password"},
	}
	badOutOpts.DialerForAPI = tunnel.NewDialer()
	badOutOpts.TunnelForAPI = tunnel
	out, err := outbound.NewEmber(badOutOpts)
	require.NoError(t, err)
	defer out.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 80})
	if err == nil && conn != nil {
		_ = conn.Close()
	}
	assert.Error(t, err, "wrong JLS password must be rejected by outer JLS auth")
}

func TestInboundEmber_ParserRoundTrip(t *testing.T) {
	t.Parallel()

	proxy, err := adapter.ParseProxy(map[string]any{
		"name":               "test-ember-out",
		"type":               "ember",
		"server":             "127.0.0.1",
		"port":               443,
		"sni":                realityDest,
		"client-fingerprint": "chrome",
		"udp":                true,
		"min-tunnels":        2,
		"max-tunnels":        8,
		"memory-profile":     "auto",
		"jls-opts": map[string]any{
			"username": "u1",
			"password": "p1",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, C.Ember, proxy.Type())
	assert.NoError(t, proxy.Close())

	inb, err := listener.ParseListener(map[string]any{
		"name":           "test-ember-in",
		"type":           "ember",
		"listen":         "127.0.0.1",
		"port":           0,
		"max-tunnels":    16,
		"memory-profile": "auto",
		"jls-config": map[string]any{
			"enable": true,
			"sni":    realityDest,
			"dest":   net.JoinHostPort(realityDest, "443"),
			"users": []any{
				map[string]any{"username": "u1", "password": "p1"},
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "test-ember-in", inb.Name())

	parsedType, err := C.ParseType("EMBER")
	require.NoError(t, err)
	require.NotNil(t, parsedType)
	assert.Equal(t, C.EMBER, *parsedType)
	assert.Equal(t, "Ember", parsedType.String())
}

func testInboundEmberUDPUoT(t *testing.T, clientFingerprint string) {
	t.Parallel()
	const username = "ember-udp-user"
	const password = "ember-udp-password"

	inOpts := inbound.EmberOption{
		BaseOption: inbound.BaseOption{
			NameStr: "ember_udp_inbound",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		JLSConfig: inbound.JLSConfig{
			Enable: true,
			Users:  []inbound.JLSUser{{Username: username, Password: password}},
			SNI:    realityDest,
			Dest:   net.JoinHostPort(realityDest, "443"),
		},
	}
	in, err := inbound.NewEmber(&inOpts)
	require.NoError(t, err)

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	tunnel.HandleUDPPacketFn = func(packet C.UDPPacket, metadata *C.Metadata) {
		defer packet.Drop()
		echo := append([]byte(nil), packet.Data()...)
		_, _ = packet.WriteBack(echo, metadata.UDPAddr())
	}

	require.NoError(t, in.Listen(tunnel))
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)

	outOpts := outbound.EmberOption{
		Name:              "ember_udp_outbound",
		Server:            addrPort.Addr().String(),
		Port:              int(addrPort.Port()),
		SNI:               realityDest,
		ClientFingerprint: clientFingerprint,
		UDP:               true,
		JLSOpts:           outbound.JLSOptions{Username: username, Password: password},
	}
	outOpts.DialerForAPI = tunnel.NewDialer()
	outOpts.TunnelForAPI = tunnel

	out, err := outbound.NewEmber(outOpts)
	require.NoError(t, err)
	defer out.Close()

	require.True(t, out.SupportUDP())
	require.True(t, out.SupportUOT())

	// Sequential & concurrent multi-packet UoT v2 round-trip verification.
	dstAddr := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		worker := worker
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			meta := &C.Metadata{
				NetWork: C.UDP,
				DstIP:   netip.MustParseAddr("8.8.8.8"),
				DstPort: 53,
			}
			pc, err := out.ListenPacketContext(ctx, meta)
			if !assert.NoError(t, err) {
				return
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(8 * time.Second))

			buf := make([]byte, 2048)
			for i := 0; i < 10; i++ {
				payload := bytes.Repeat([]byte{byte('A' + (worker*10+i)%26)}, 32+i*100)
				n, err := pc.WriteTo(payload, dstAddr)
				if !assert.NoError(t, err) || !assert.Equal(t, len(payload), n) {
					return
				}
				rn, fromAddr, err := pc.ReadFrom(buf)
				if !assert.NoError(t, err) {
					return
				}
				assert.Equal(t, payload, buf[:rn])
				assert.Equal(t, dstAddr.String(), fromAddr.String())
			}
		}()
	}
	wg.Wait()
}

func TestInboundEmber_JLS_UDP_UoT(t *testing.T) {
	t.Parallel()
	t.Run("Conn", func(t *testing.T) {
		testInboundEmberUDPUoT(t, "")
	})
	t.Run("UConn", func(t *testing.T) {
		testInboundEmberUDPUoT(t, "chrome")
	})
}

func TestInboundEmber_JLS_FallbackRelay(t *testing.T) {
	t.Parallel()
	inOpts := inbound.EmberOption{
		BaseOption: inbound.BaseOption{
			NameStr: "ember_fallback_inbound",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		JLSConfig: inbound.JLSConfig{
			Enable: true,
			Users:  []inbound.JLSUser{{Username: "valid-user", Password: "valid-password"}},
			SNI:    realityDest,
			Dest:   net.JoinHostPort(realityDest, "443"),
		},
	}
	in, err := inbound.NewEmber(&inOpts)
	require.NoError(t, err)

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	require.NoError(t, in.Listen(tunnel))
	defer in.Close()

	// Probe the Ember inbound with a plain non-JLS HTTPS client (unauthenticated active probe).
	// L1 (JLS) MUST transparently relay the connection to the decoy Dest (TestTunnel's HTTPS server)
	// without ever reaching Ember L2.
	probeTLS := tlsClientConfig.Clone()
	probeTLS.ServerName = realityDest
	probeClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, in.Address())
			},
			TLSClientConfig:   probeTLS,
			ForceAttemptHTTP2: true,
		},
	}
	defer probeClient.CloseIdleConnections()

	const probeSize = 4096
	req, err := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("https://%s%s?size=%d", realityDest, httpPath, probeSize),
		bytes.NewReader(httpData[:probeSize]),
	)
	require.NoError(t, err)

	resp, err := probeClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 2, resp.ProtoMajor)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, httpData[:probeSize], body)
}
