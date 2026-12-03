package endpointservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const relayMaxFrame = 65507

const (
	relayUDPTicket byte = 'T'
	relayUDPData   byte = 'D'
)

type relayHandshake struct {
	Version string             `json:"version"`
	Scope   WireGuardPathScope `json:"scope"`
	RelayID string             `json:"relayId"`
	Ticket  string             `json:"ticket"`
}

type LocalRelayBridge struct {
	local     relayLoopbackConn
	remote    net.Conn
	bindFrame []byte
	bound     chan struct{}
	done      chan struct{}
	once      sync.Once
	wg        sync.WaitGroup
	mu        sync.RWMutex
	kernel    netip.AddrPort
}

type relayLoopbackConn interface {
	LocalAddr() net.Addr
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	Close() error
}

func listenRelayLoopback() (relayLoopbackConn, error) {
	return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
}

// OpenLocalRelayBridge negotiates a ticket before forwarding any WireGuard datagrams.
func OpenLocalRelayBridge(ctx context.Context, endpoint WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (*LocalRelayBridge, error) {
	if !scope.ValidUntil.After(time.Now()) || len(ticket) == 0 || len(ticket) > 8192 ||
		!validPathEndpoint(endpoint.TLSTCPAddr) || !validEndpointHost(endpoint.ServerName) {
		return nil, errors.New("invalid relay tunnel grant")
	}
	var roots *x509.CertPool
	if endpoint.CACertificatePEM != "" {
		roots = x509.NewCertPool()
		if len(endpoint.CACertificatePEM) > 65536 || !roots.AppendCertsFromPEM([]byte(endpoint.CACertificatePEM)) {
			return nil, errors.New("invalid WireGuard relay CA")
		}
	}
	ctx, cancel := context.WithDeadline(ctx, scope.ValidUntil)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: endpoint.ServerName, RootCAs: roots, MinVersion: tls.VersionTLS13}}
	remote, err := dialer.DialContext(ctx, "tcp", endpoint.TLSTCPAddr)
	if err != nil {
		return nil, err
	}
	closeOnCancel := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer closeOnCancel()
	deadline, _ := ctx.Deadline()
	if err := remote.SetDeadline(deadline); err != nil {
		_ = remote.Close()
		return nil, err
	}
	hello, err := json.Marshal(relayHandshake{Version: WireGuardPathVersion, Scope: scope, RelayID: endpoint.RelayID, Ticket: ticket})
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	if err := writeRelayFrame(remote, hello); err != nil {
		_ = remote.Close()
		return nil, err
	}
	ack, err := readRelayFrame(remote, make([]byte, 1))
	if err != nil || ack[0] != 1 || !closeOnCancel() {
		_ = remote.Close()
		return nil, errors.New("WireGuard relay rejected the scoped handshake")
	}
	if err := remote.SetDeadline(scope.ValidUntil); err != nil {
		_ = remote.Close()
		return nil, err
	}
	local, err := listenRelayLoopback()
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	b := &LocalRelayBridge{local: local, remote: remote, done: make(chan struct{})}
	b.wg.Go(b.forwardUplink)
	b.wg.Go(b.forwardDownlink)
	return b, nil
}

// OpenLocalUDPRelayBridge binds a Core relay ticket and forwards opaque datagrams.
func OpenLocalUDPRelayBridge(ctx context.Context, endpoint WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (*LocalRelayBridge, error) {
	return openLocalUDPRelayBridge(ctx, endpoint, scope, ticket, (&net.Dialer{}).DialContext, listenRelayLoopback)
}

func openLocalUDPRelayBridge(ctx context.Context, endpoint WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string,
	dial func(context.Context, string, string) (net.Conn, error), listen func() (relayLoopbackConn, error)) (*LocalRelayBridge, error) {
	if !scope.ValidUntil.After(time.Now()) || len(ticket) == 0 || len(ticket) > 8192 || !validPathEndpoint(endpoint.UDPAddr) {
		return nil, errors.New("invalid relay tunnel grant")
	}
	ctx, cancel := context.WithDeadline(ctx, scope.ValidUntil)
	defer cancel()
	remote, err := dial(ctx, "udp", endpoint.UDPAddr)
	if err != nil {
		return nil, err
	}
	local, err := listen()
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	b := &LocalRelayBridge{local: local, remote: remote, bindFrame: append([]byte{relayUDPTicket}, ticket...), bound: make(chan struct{}), done: make(chan struct{})}
	if err := remote.SetDeadline(scope.ValidUntil); err != nil {
		_ = b.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, b.shutdown)
	err = writeRelayDatagram(remote, b.bindFrame)
	if !stop() || ctx.Err() != nil || err != nil {
		_ = b.Close()
		return nil, errors.Join(err, ctx.Err(), errors.New("WireGuard relay ticket was not sent"))
	}
	b.wg.Go(b.forwardUplink)
	b.wg.Go(b.forwardUDPDownlink)
	b.wg.Go(func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		expiry := time.NewTimer(time.Until(scope.ValidUntil))
		defer expiry.Stop()
		retry, bound := ticker.C, b.bound
		for {
			select {
			case <-b.done:
				return
			case <-expiry.C:
				b.shutdown()
				return
			case <-bound:
				ticker.Stop()
				retry, bound = nil, nil
			case <-retry:
				if writeRelayDatagram(remote, b.bindFrame) != nil {
					b.shutdown()
					return
				}
			}
		}
	})
	return b, nil
}

func (b *LocalRelayBridge) Endpoint() string { return b.local.LocalAddr().String() }

func (b *LocalRelayBridge) Done() <-chan struct{} { return b.done }

func (b *LocalRelayBridge) setWireGuardPort(port uint16) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.kernel = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

func (b *LocalRelayBridge) shutdown() {
	b.once.Do(func() {
		_ = b.remote.Close()
		_ = b.local.Close()
		close(b.done)
	})
}

func (b *LocalRelayBridge) Close() error {
	b.shutdown()
	b.wg.Wait()
	return nil
}

func (b *LocalRelayBridge) forwardUplink() {
	defer b.shutdown()
	buffer := make([]byte, relayMaxFrame+1)
	packet := buffer[:relayMaxFrame]
	if b.bound != nil {
		buffer[0] = relayUDPData
		packet = buffer[1:]
	}
	for {
		n, origin, err := b.local.ReadFromUDPAddrPort(packet)
		if err != nil {
			return
		}
		if !isOpaqueWireGuardPacket(packet[:n]) || !origin.Addr().IsLoopback() {
			continue
		}
		b.mu.Lock()
		if !b.kernel.IsValid() {
			b.kernel = origin
		}
		kernel := b.kernel
		b.mu.Unlock()
		if origin == kernel {
			var err error
			if b.bound != nil {
				if n >= relayMaxFrame {
					continue
				}
				select {
				case <-b.bound:
				default:
					if writeRelayDatagram(b.remote, b.bindFrame) != nil {
						return
					}
				}
				err = writeRelayDatagram(b.remote, buffer[:n+1])
			} else {
				err = writeRelayFrame(b.remote, packet[:n])
			}
			if err != nil {
				return
			}
		}
	}
}

func (b *LocalRelayBridge) forwardDownlink() {
	defer b.shutdown()
	buffer := make([]byte, relayMaxFrame)
	for {
		packet, err := readRelayFrame(b.remote, buffer)
		if err != nil {
			return
		}
		if !isOpaqueWireGuardPacket(packet) {
			return
		}
		if err := b.writeLoopback(packet); err != nil {
			return
		}
	}
}

func (b *LocalRelayBridge) forwardUDPDownlink() {
	defer b.shutdown()
	buffer := make([]byte, relayMaxFrame+1)
	bound := b.bound
	for {
		n, err := b.remote.Read(buffer)
		if err != nil {
			return
		}
		if n < 2 || n > relayMaxFrame || buffer[0] != relayUDPData || !isOpaqueWireGuardPacket(buffer[1:n]) {
			continue
		}
		if bound != nil {
			close(bound)
			bound = nil
		}
		if err := b.writeLoopback(buffer[1:n]); err != nil {
			return
		}
	}
}

func (b *LocalRelayBridge) writeLoopback(packet []byte) error {
	b.mu.RLock()
	kernel := b.kernel
	b.mu.RUnlock()
	if kernel.IsValid() {
		_, err := b.local.WriteToUDPAddrPort(packet, kernel)
		return err
	}
	return nil
}

func writeRelayDatagram(w io.Writer, packet []byte) error {
	n, err := w.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func writeRelayFrame(w io.Writer, packet []byte) error {
	if len(packet) == 0 || len(packet) > relayMaxFrame {
		return errors.New("invalid WireGuard relay frame size")
	}
	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame, uint16(len(packet)))
	copy(frame[2:], packet)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func readRelayFrame(r io.Reader, buffer []byte) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size == 0 || size > len(buffer) {
		return nil, errors.New("invalid WireGuard relay frame size")
	}
	_, err := io.ReadFull(r, buffer[:size])
	return buffer[:size], err
}

func isOpaqueWireGuardPacket(packet []byte) bool {
	if len(packet) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(packet) {
	case 1:
		return len(packet) == 148
	case 2:
		return len(packet) == 92
	case 3:
		return len(packet) == 64
	case 4:
		return len(packet) >= 32
	default:
		return false
	}
}
