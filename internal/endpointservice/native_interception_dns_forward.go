package endpointservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

type nativeDNSForward struct {
	v4tcp   net.Listener
	v4udp   nativeDNSPacketConn
	proxy   *nativeDNSProxy
	proxy4  *nativeDNSProxy
	started bool
}

func (s nativeDNSListeners) reserve() (*nativeDNSForward, error) {
	f := &nativeDNSForward{}
	var err error
	f.v4tcp, err = s.tcp("tcp4", "127.0.0.1:53")
	if err != nil {
		return nil, errors.New("native DNS TCP port occupied")
	}
	f.v4udp, err = s.udp("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:53")))
	if err != nil {
		f.close()
		return nil, errors.New("native DNS UDP port occupied")
	}
	tcp, err := s.tcp("tcp6", "[::1]:53")
	if err != nil {
		f.close()
		return nil, errors.New("native IPv6 DNS TCP port occupied")
	}
	udp, err := s.udp("udp6", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[::1]:53")))
	if err != nil {
		tcp.Close()
		f.close()
		return nil, errors.New("native IPv6 DNS UDP port occupied")
	}
	f.proxy = &nativeDNSProxy{forward: true, tcp: tcp, udp: udp, sem: make(chan struct{}, 64), until: time.Now().Add(24 * time.Hour), dial: func(ctx context.Context, network string, target netip.AddrPort) (net.Conn, error) {
		if target != netip.MustParseAddrPort("127.0.0.1:53") {
			return nil, errors.New("invalid loopback DNS forwarding target")
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, target.String())
	}}
	return f, nil
}
func (f *nativeDNSForward) useLocalResolver(source *nativeDNSProxy, split *splitDNSCoordinator) {
	configure := func(tcp net.Listener, udp nativeDNSPacketConn) *nativeDNSProxy {
		return &nativeDNSProxy{tcp: tcp, udp: udp, sem: make(chan struct{}, 64), scopes: source.scopes,
			records: source.records, dial: source.dial, until: source.until, splitDNS: split}
	}
	f.proxy = configure(f.proxy.tcp, f.proxy.udp)
	f.proxy4 = configure(f.v4tcp, f.v4udp)
	f.v4tcp, f.v4udp = nil, nil
}

func (f *nativeDNSForward) releaseIPv4() {
	if f == nil {
		return
	}
	if f.v4tcp != nil {
		f.v4tcp.Close()
		f.v4tcp = nil
	}
	if f.v4udp != nil {
		f.v4udp.Close()
		f.v4udp = nil
	}
}
func (f *nativeDNSForward) start() error {
	if f == nil || f.proxy == nil {
		return errors.New("native DNS forwarding unavailable")
	}
	if f.started {
		return nil
	}
	for _, proxy := range []*nativeDNSProxy{f.proxy, f.proxy4} {
		if proxy == nil {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		proxy.cancel = cancel
		proxy.workers.Add(2)
		go proxy.serveTCP(ctx)
		go proxy.serveUDP(ctx)
	}
	f.started = true
	return nil
}
func (f *nativeDNSForward) close() {
	if f == nil {
		return
	}
	f.releaseIPv4()
	for _, proxy := range []*nativeDNSProxy{f.proxy, f.proxy4} {
		if proxy == nil {
			continue
		}
		if f.started {
			proxy.close()
		} else {
			_ = proxy.tcp.Close()
			_ = proxy.udp.Close()
		}
	}
	f.proxy, f.proxy4 = nil, nil
}

func (f *nativeDNSForward) quiesce(ctx context.Context) error {
	if f == nil || f.proxy == nil {
		return nil
	}
	return errors.Join(f.proxy.quiesce(ctx), f.proxy4.quiesce(ctx))
}
