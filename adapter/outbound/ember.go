package outbound

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/ember"
	"github.com/metacubex/mihomo/transport/jls"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
)

type Ember struct {
	*Base
	client *ember.Client
	option *EmberOption
}

type EmberOption struct {
	BasicOption
	Name              string     `proxy:"name"`
	Server            string     `proxy:"server"`
	Port              int        `proxy:"port"`
	SNI               string     `proxy:"sni,omitempty"`
	ALPN              []string   `proxy:"alpn,omitempty"`
	JLSOpts           JLSOptions `proxy:"jls-opts"`
	ClientFingerprint string     `proxy:"client-fingerprint,omitempty"`
	UDP               bool       `proxy:"udp,omitempty"`
	MinTunnels        int        `proxy:"min-tunnels,omitempty"`
	MaxTunnels        int        `proxy:"max-tunnels,omitempty"`
	MemoryProfile     string     `proxy:"memory-profile,omitempty"`
	MinDetectMs       int        `proxy:"min-detect-ms,omitempty"`
	MaxWindowKiB      int        `proxy:"max-window-kib,omitempty"`
}

func (e *Ember) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	req := ember.OpenFromHostPort(metadata.String(), metadata.DstPort)
	st, err := e.client.DialStream(ctx, req)
	if err != nil {
		return nil, err
	}
	return NewConn(st, e), nil
}

func (e *Ember) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = e.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	uotDest := uot.RequestDestination(2)
	req := ember.OpenFromHostPort(uotDest.Fqdn, uotDest.Port)
	st, err := e.client.DialStream(ctx, req)
	if err != nil {
		return nil, err
	}
	destination := M.SocksaddrFromNet(metadata.UDPAddr())
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(st, uot.Request{Destination: destination})), e), nil
}

// SupportUOT implements C.ProxyAdapter
func (e *Ember) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter
func (e *Ember) ProxyInfo() C.ProxyInfo {
	info := e.Base.ProxyInfo()
	info.DialerProxy = e.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (e *Ember) Close() error {
	return e.client.Close()
}

// buildEmberOuterDialer constructs an L1 Authenticated Transport dialer satisfying
// the Ember L1 Capability Contract.
//
// Reference L1 Profile A (JLS) is currently supported via jls-opts; additional L1
// profiles (e.g., mTLS+Pinning, REALITY, ShadowTLS v3) can be dispatched here
// without changing the Ember L2 engine.
func buildEmberOuterDialer(dialer C.Dialer, addr string, option EmberOption) (func(context.Context) (net.Conn, error), error) {
	jlsBase, err := option.JLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	if jlsBase != nil {
		sni := option.SNI
		if sni == "" {
			sni = option.Server
		}
		jlsClientCfg := &jls.ClientConfig{
			Config:            *jlsBase,
			ServerName:        sni,
			ALPN:              append([]string(nil), option.ALPN...),
			ClientFingerprint: option.ClientFingerprint,
		}
		return func(ctx context.Context) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			conn, err := jls.NewClient(ctx, rawConn, jlsClientCfg)
			if err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return conn, nil
		}, nil
	}
	return nil, errors.New("ember: an L1 outer transport profile (currently jls-opts with username and password) is required")
}

func NewEmber(option EmberOption) (*Ember, error) {
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Ember{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Ember,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	dialOuter, err := buildEmberOuterDialer(outbound.dialer, addr, option)
	if err != nil {
		return nil, err
	}

	prof := ember.MemoryProfile(strings.ToLower(strings.TrimSpace(option.MemoryProfile)))

	client, err := ember.NewClient(ember.ClientConfig{
		DialOuter:       dialOuter,
		MinTunnels:      option.MinTunnels,
		MaxTunnels:      option.MaxTunnels,
		MemoryProfile:   prof,
		MinDetect:       time.Duration(option.MinDetectMs) * time.Millisecond,
		MaxStreamWindow: uint64(option.MaxWindowKiB) * 1024,
	})
	if err != nil {
		return nil, err
	}
	outbound.client = client
	return outbound, nil
}
