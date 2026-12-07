package inbound

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/jls"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/ember"

	"github.com/metacubex/sing/common/auth"
	M "github.com/metacubex/sing/common/metadata"
)

type EmberOption struct {
	BaseOption
	JLSConfig       JLSConfig `inbound:"jls-config"`
	PaddingScheme   string    `inbound:"padding-scheme,omitempty"`
	MaxTunnels      int       `inbound:"max-tunnels,omitempty"`
	MemoryProfile   string    `inbound:"memory-profile,omitempty"`
	MinDetectMs     int       `inbound:"min-detect-ms,omitempty"`
	MaxWindowKiB    int       `inbound:"max-window-kib,omitempty"`
	DetachedGraceMs int       `inbound:"detached-grace-ms,omitempty"`
}

func (o EmberOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type emberOuterListener struct {
	wrap          func(net.Listener) net.Listener
	ownerIdentity func(net.Conn) (string, bool)
}

// buildEmberOuterListener constructs an L1 Authenticated Transport listener wrapper
// satisfying the Ember L1 Capability Contract.
//
// Reference L1 Profile A (JLS) is currently supported via jls-config; additional L1
// profiles (e.g., mTLS+Pinning, REALITY, ShadowTLS v3) can be dispatched here
// without changing the Ember L2 engine.
func buildEmberOuterListener(vs LC.EmberServer, tunnel C.Tunnel) (*emberOuterListener, error) {
	if vs.JLSConfig.Enable {
		jlsBuilder, err := jls.New(vs.JLSConfig, tunnel)
		if err != nil {
			return nil, err
		}
		return &emberOuterListener{
			wrap:          jlsBuilder.NewListener,
			ownerIdentity: jls.UserFromConn,
		}, nil
	}
	return nil, errors.New("ember: an L1 outer transport profile (currently jls-config) must be enabled")
}

type Ember struct {
	*Base
	config *EmberOption
	vs     LC.EmberServer

	mu        sync.Mutex
	closed    bool
	ctx       context.Context
	cancel    context.CancelFunc
	listeners []net.Listener
	server    *ember.Server
}

func NewEmber(options *EmberOption) (*Ember, error) {
	if !options.JLSConfig.Enable {
		return nil, errors.New("ember: an L1 outer transport profile (currently jls-config) must be enabled")
	}
	base, err := NewBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	return &Ember{
		Base:   base,
		config: options,
		vs: LC.EmberServer{
			Enable:          true,
			Listen:          base.RawAddress(),
			JLSConfig:       options.JLSConfig.Build(),
			PaddingScheme:   options.PaddingScheme,
			MaxTunnels:      options.MaxTunnels,
			MemoryProfile:   options.MemoryProfile,
			MinDetectMs:     options.MinDetectMs,
			MaxWindowKiB:    options.MaxWindowKiB,
			DetachedGraceMs: options.DetachedGraceMs,
		},
	}, nil
}

// Config implements constant.InboundListener
func (e *Ember) Config() C.InboundConfig {
	return e.config
}

// Address implements constant.InboundListener
func (e *Ember) Address() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var addrList []string
	for _, lis := range e.listeners {
		addrList = append(addrList, lis.Addr().String())
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (e *Ember) Listen(tunnel C.Tunnel) error {
	outer, err := buildEmberOuterListener(e.vs, tunnel)
	if err != nil {
		return err
	}

	var paddingRules *ember.PaddingRuleSet
	if text := strings.TrimSpace(e.vs.PaddingScheme); text != "" {
		rules, err := ember.NewPaddingRuleSet(6, 3, 500, text)
		if err != nil {
			return err
		}
		paddingRules = rules
	}

	// Using sing ListenerHandler automatically handles both TCP and UoT v2 UDP streams.
	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.EMBER,
		Additions: e.Additions(),
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := ember.NewServer(ember.ServerConfig{
		MaxTunnelsPerSession: e.vs.MaxTunnels,
		MemoryProfile:        ember.MemoryProfile(strings.ToLower(strings.TrimSpace(e.vs.MemoryProfile))),
		MaxStreamWindow:      uint64(e.vs.MaxWindowKiB) * 1024,
		MinDetect:            time.Duration(e.vs.MinDetectMs) * time.Millisecond,
		DetachedGrace:        time.Duration(e.vs.DetachedGraceMs) * time.Millisecond,
		PaddingRules:         paddingRules,
		OnStream: func(streamCtx context.Context, user string, remoteAddr net.Addr, st *ember.Stream) {
			defer st.Close()
			if err := st.ServerAcceptDial(); err != nil {
				return
			}
			req := st.OpenRequest()
			dest := M.ParseSocksaddrHostPort(req.TargetHost(), req.Port)
			if user != "" {
				streamCtx = auth.ContextWithUser(streamCtx, user)
			}
			h.NewConnection(streamCtx, st, M.Metadata{
				Source:      M.SocksaddrFromNet(remoteAddr),
				Destination: dest,
			})
		},
	})

	lc := e.ListenConfig()
	var listeners []net.Listener
	for _, addr := range strings.Split(e.vs.Listen, ",") {
		rawLis, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			cancel()
			_ = srv.Close()
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return err
		}
		listeners = append(listeners, outer.wrap(rawLis))
	}

	e.mu.Lock()
	e.ctx = ctx
	e.cancel = cancel
	e.listeners = listeners
	e.server = srv
	e.mu.Unlock()

	for _, lis := range listeners {
		lis := lis
		go func() {
			for {
				c, err := lis.Accept()
				if err != nil {
					e.mu.Lock()
					closed := e.closed
					e.mu.Unlock()
					if closed {
						return
					}
					continue
				}
				ownerID, ok := outer.ownerIdentity(c)
				if !ok {
					_ = c.Close()
					continue
				}
				go func(conn net.Conn, identity string) {
					_ = srv.HandleTunnel(ctx, identity, conn)
				}(c, ownerID)
			}
		}()
	}

	log.Infoln("Ember[%s] proxy listening at: %s", e.Name(), e.Address())
	return nil
}

// Close implements constant.InboundListener
func (e *Ember) Close() error {
	e.mu.Lock()
	e.closed = true
	cancel := e.cancel
	listeners := e.listeners
	srv := e.server
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var retErr error
	for _, lis := range listeners {
		if err := lis.Close(); err != nil {
			retErr = err
		}
	}
	if srv != nil {
		if err := srv.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}
	return retErr
}

var _ C.InboundListener = (*Ember)(nil)
