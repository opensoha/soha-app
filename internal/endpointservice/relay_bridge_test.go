package endpointservice

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestPack03RelayPreservesOpaqueDatagramsAndFrameBounds(t *testing.T) {
	payload := append([]byte{4, 0, 0, 0}, bytes.Repeat([]byte{0x96}, 108)...)
	datagrams := [][]byte{payload, append([]byte{1, 0, 0, 0}, make([]byte, 144)...)}
	var wire bytes.Buffer
	for _, original := range datagrams {
		if !isOpaqueWireGuardPacket(original) {
			t.Fatal("valid WireGuard packet rejected")
		}
		if err := writeRelayFrame(&wire, original); err != nil {
			t.Fatal(err)
		}
	}
	buffer := make([]byte, relayMaxFrame)
	for _, original := range datagrams {
		got, err := readRelayFrame(&wire, buffer)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("opaque payload round trip changed: %v", err)
		}
	}
	if _, err := readRelayFrame(bytes.NewReader([]byte{0xff, 0xff}), buffer); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if _, err := readRelayFrame(bytes.NewReader([]byte{0, 32, 4}), buffer); err == nil {
		t.Fatal("truncated frame accepted")
	}
	if isOpaqueWireGuardPacket([]byte("not a WireGuard datagram")) {
		t.Fatal("invalid UDP packet accepted")
	}
}

type relayTestDatagram struct {
	payload []byte
	address netip.AddrPort
}

type relayTestLoopback struct {
	in, out chan relayTestDatagram
	done    chan struct{}
	once    sync.Once
}

func newRelayTestLoopback() *relayTestLoopback {
	return &relayTestLoopback{in: make(chan relayTestDatagram), out: make(chan relayTestDatagram), done: make(chan struct{})}
}

func (p *relayTestLoopback) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:41234"))
}

func (p *relayTestLoopback) ReadFromUDPAddrPort(buffer []byte) (int, netip.AddrPort, error) {
	select {
	case <-p.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	case packet := <-p.in:
		return copy(buffer, packet.payload), packet.address, nil
	}
}

func (p *relayTestLoopback) WriteToUDPAddrPort(buffer []byte, target netip.AddrPort) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	case p.out <- relayTestDatagram{bytes.Clone(buffer), target}:
		return len(buffer), nil
	}
}

func (p *relayTestLoopback) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

func TestPack03UDPRelayFramingRetryAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ticket = "raw\x00\x95ticket"
		local := newRelayTestLoopback()
		remote, core := net.Pipe()
		defer func() { _ = core.Close() }()
		endpoint := WireGuardRelayEndpoint{UDPAddr: "192.0.2.15:3478"}
		scope := WireGuardPathScope{ValidUntil: time.Now().Add(3 * time.Second)}
		opened := make(chan *LocalRelayBridge, 1)
		go func() {
			b, err := openLocalUDPRelayBridge(t.Context(), endpoint, scope, ticket, func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "udp" || address != endpoint.UDPAddr {
					t.Errorf("dialed %s %s", network, address)
				}
				return remote, nil
			}, func() (relayLoopbackConn, error) { return local, nil })
			if err != nil {
				t.Error(err)
			}
			opened <- b
		}()
		read := func(want []byte) {
			t.Helper()
			_ = core.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			var buffer [256]byte
			n, err := core.Read(buffer[:])
			if err != nil || !bytes.Equal(buffer[:n], want) {
				t.Fatalf("relay received %x, %v, want %x", buffer[:n], err, want)
			}
		}
		bind := append([]byte{'T'}, ticket...)
		read(bind)
		b := <-opened
		if b == nil {
			t.Fatal("UDP bridge did not open")
		}
		defer func() { _ = b.Close() }()
		// Dropping the first bind must trigger the same ticket datagram again.
		read(bind)
		kernel := netip.MustParseAddrPort("127.0.0.1:41235")
		b.setWireGuardPort(kernel.Port())
		opaque := make([]byte, 148)
		opaque[0] = 1
		frame := append([]byte{'D'}, opaque...)
		local.in <- relayTestDatagram{[]byte("plaintext"), kernel}
		local.in <- relayTestDatagram{opaque, netip.MustParseAddrPort("192.0.2.77:41235")}
		local.in <- relayTestDatagram{opaque, netip.MustParseAddrPort("127.0.0.1:41236")}
		local.in <- relayTestDatagram{opaque, kernel}
		read(bind)
		read(frame)
		_, _ = core.Write([]byte{'D', 1, 0, 0, 0})
		_, _ = core.Write(append([]byte{'T'}, opaque...))
		_, _ = core.Write(frame)
		var got relayTestDatagram
		select {
		case got = <-local.out:
		case <-b.Done():
			t.Fatal("relay did not deliver valid WireGuard downlink")
		}
		if got.address != kernel || !bytes.Equal(got.payload, opaque) {
			t.Fatalf("bad WireGuard downlink %+v", got)
		}
		synctest.Wait()
		_ = core.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := core.Read(make([]byte, 256)); err == nil {
			t.Fatal("relay continued sending tickets after valid downlink")
		}
		time.Sleep(time.Until(scope.ValidUntil))
		synctest.Wait()
		select {
		case <-b.Done():
		default:
			t.Fatal("UDP bridge survived its lease")
		}
		select {
		case <-local.done:
		default:
			t.Fatal("UDP bridge expiry left the loopback socket open")
		}
	})
}

func TestPack03UDPRelayRejectsInvalidGrantBeforeDial(t *testing.T) {
	for _, tc := range []struct {
		name, address, ticket string
		until                 time.Time
	}{
		{"expired", "192.0.2.15:3478", "ticket", time.Now().Add(-time.Second)},
		{"empty ticket", "192.0.2.15:3478", "", time.Now().Add(time.Minute)},
		{"oversized ticket", "192.0.2.15:3478", string(bytes.Repeat([]byte{'a'}, 8193)), time.Now().Add(time.Minute)},
		{"invalid endpoint", "192.0.2.15:0", "ticket", time.Now().Add(time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := openLocalUDPRelayBridge(t.Context(), WireGuardRelayEndpoint{UDPAddr: tc.address}, WireGuardPathScope{ValidUntil: tc.until}, tc.ticket, nil, nil); err == nil {
				t.Fatal("invalid relay grant was accepted")
			}
		})
	}
}
