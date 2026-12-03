package endpointservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type pathSystemFixture struct {
	mu     sync.Mutex
	active *TunnelPeer
	direct bool
}

func (s *pathSystemFixture) SetPathPeer(_ context.Context, _ string, peer *TunnelPeer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = peer
	return nil
}

func (s *pathSystemFixture) PathHandshake(_ context.Context, _ string, endpoint string) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil || s.active.Endpoint != endpoint || endpoint == directFixture && !s.direct {
		return time.Time{}, errors.New("no authenticated response")
	}
	return time.Now(), nil
}

const directFixture = "192.0.2.10:51820"

type pathBridgeFixture struct {
	done chan struct{}
	once sync.Once
}

func (b *pathBridgeFixture) Endpoint() string      { return "127.0.0.1:41234" }
func (b *pathBridgeFixture) Done() <-chan struct{} { return b.done }
func (b *pathBridgeFixture) Close() error {
	b.once.Do(func() { close(b.done) })
	return nil
}

func TestPack03PeerDirectRelaySwitchbackAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		system := &pathSystemFixture{}
		bridge := &pathBridgeFixture{done: make(chan struct{})}
		controller := newPeerPathController(system)
		controller.open = func(context.Context, WireGuardRelayEndpoint, WireGuardPathScope, string) (pathBridge, error) {
			return bridge, nil
		}
		controller.probe = time.Second
		controller.recheck = 3 * time.Second
		controller.start([]pathPeer{{
			peer:       TunnelPeer{PublicKey: "peer", AllowedIPs: []string{"10.20.0.0/24"}},
			scope:      WireGuardPathScope{PairID: "pair", PolicyEpoch: 5, ValidUntil: time.Now().Add(5 * time.Second)},
			candidates: []string{directFixture}, tls: true, relay: WireGuardRelayEndpoint{RelayID: "relay-a"},
		}})
		defer controller.stop()
		check := func(mode, relay string, allowed bool) {
			t.Helper()
			synctest.Wait()
			o := controller.Readback().Observations[0]
			if o.Mode != mode || o.RelayID != relay || o.Scope.PolicyEpoch != 5 {
				t.Fatalf("got observation %+v, want %s / %s", o, mode, relay)
			}
			system.mu.Lock()
			defer system.mu.Unlock()
			if (system.active != nil && len(system.active.AllowedIPs) == 1) != allowed {
				t.Fatalf("peer state after %s = %+v", mode, system.active)
			}
		}
		time.Sleep(1100 * time.Millisecond)
		check("relay_tls_tcp", "relay-a", true)
		system.mu.Lock()
		system.direct = true
		system.mu.Unlock()
		time.Sleep(2100 * time.Millisecond)
		check("direct", "", true)
		select {
		case <-bridge.Done():
		default:
			t.Fatal("switchback did not close relay")
		}
		time.Sleep(2 * time.Second)
		check("disconnected", "", false)
	})
}

func TestPack03PeerPolicyEpochRollbackAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		system := &pathSystemFixture{direct: true}
		controller := newPeerPathController(system)
		p := pathPeer{peer: TunnelPeer{PublicKey: "peer", AllowedIPs: []string{"10.0.0.0/24"}}, candidates: []string{directFixture},
			scope: WireGuardPathScope{DeploymentID: "test", PairID: "pair", PolicyEpoch: 4, ValidUntil: time.Now().Add(time.Hour)}}
		executor := &Executor{}
		if !executor.acceptPathEpochs([]pathPeer{p}) {
			t.Fatal("initial epoch rejected")
		}
		controller.start([]pathPeer{p})
		synctest.Wait()
		controller.stop()
		if system.active != nil || controller.Readback().Observations[0].Mode != "disconnected" {
			t.Fatal("revoked peer remained active")
		}
		p.scope.PolicyEpoch = 3
		if executor.acceptPathEpochs([]pathPeer{p}) {
			t.Fatal("accepted an older policy epoch")
		}
	})
}

func TestPack03PeerUDPRelaySwitchbackAndTLSFallback(t *testing.T) {
	for _, tlsAvailable := range []bool{false, true} {
		name := "UDP only"
		if tlsAvailable {
			name = "TLS dial fails"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				system := &pathSystemFixture{direct: true}
				controller := newPeerPathController(system)
				controller.probe, controller.recheck = time.Second, 3*time.Second
				until := time.Now().Add(12 * time.Second)
				transports := []string{"udp"}
				if tlsAvailable {
					transports = append(transports, "tls_tcp")
				}
				d := ConfigurationDesired{
					ValidUntil: until, NetworkLeases: []NetworkLease{{ID: "lease", SessionID: "session", ExpiresAt: until}},
					WireGuard: &WireGuardConfiguration{Peers: []WireGuardPeer{{RuntimeID: "gateway"}}},
					VPNConnectivity: &WireGuardPathPlan{
						Version: WireGuardPathVersion,
						Peers: []WireGuardPathGrant{{
							Scope:      WireGuardPathScope{DeploymentID: "test", PairID: "pair", PolicyEpoch: 1, SessionID: "session", LeaseID: "lease", PeerRuntimeID: "gateway", ValidUntil: until},
							Candidates: []string{directFixture},
							Relay:      &WireGuardPathRelay{RelayID: "relay", TicketRef: "ticket", Transports: transports},
						}},
						RelayTickets:   map[string]string{"ticket": "raw-ticket"},
						RelayEndpoints: map[string]WireGuardRelayEndpoint{"relay": {RelayID: "relay", TLSTCPAddr: "192.0.2.15:443", ServerName: "relay.example.test", UDPAddr: "192.0.2.15:3478"}},
					},
				}
				peers, err := pathPeers(d, TunnelPlan{Peers: []TunnelPeer{{PublicKey: "peer", AllowedIPs: []string{"10.20.0.0/24"}}}}, time.Now())
				if err != nil || len(peers) != 1 || !peers[0].udp || peers[0].tls != tlsAvailable {
					t.Fatalf("unexpected relay paths %v, %v", peers, err)
				}
				var opens []string
				controller.open = func(context.Context, WireGuardRelayEndpoint, WireGuardPathScope, string) (pathBridge, error) {
					opens = append(opens, "tls_tcp")
					return nil, errors.New("TLS relay unavailable")
				}
				local := newRelayTestLoopback()
				controller.openUDP = func(ctx context.Context, relay WireGuardRelayEndpoint, scope WireGuardPathScope, ticket string) (pathBridge, error) {
					opens = append(opens, "udp")
					remote, core := net.Pipe()
					go func() {
						defer func() { _ = core.Close() }()
						_, _ = io.Copy(io.Discard, core)
					}()
					return openLocalUDPRelayBridge(ctx, relay, scope, ticket,
						func(context.Context, string, string) (net.Conn, error) { return remote, nil },
						func() (relayLoopbackConn, error) { return local, nil })
				}
				controller.start(peers)
				defer controller.stop()
				check := func(mode, relay string) {
					t.Helper()
					synctest.Wait()
					o := controller.Readback().Observations[0]
					if o.Mode != mode || o.RelayID != relay {
						t.Fatalf("path observation %+v, want %s / %s", o, mode, relay)
					}
				}
				check("direct", "")
				system.mu.Lock()
				system.direct = false
				system.mu.Unlock()
				time.Sleep(4100 * time.Millisecond)
				check("relay_udp", "relay")
				manager := &Manager{executor: &CoordinatedExecutor{wireGuard: &Executor{paths: controller}}, now: time.Now, startedAt: time.Now()}
				if status := manager.Status(); status.PathMode != "relay_udp" || status.ActiveRelayID != "relay" {
					t.Fatalf("unexpected endpoint path status %+v", status)
				}
				want := []string{"udp"}
				if tlsAvailable {
					want = []string{"tls_tcp", "udp"}
				}
				if !reflect.DeepEqual(opens, want) {
					t.Fatalf("relay attempts %v, want %v", opens, want)
				}
				system.mu.Lock()
				system.direct = true
				system.mu.Unlock()
				time.Sleep(3 * time.Second)
				check("direct", "")
				select {
				case <-local.done:
				default:
					t.Fatal("direct switchback left the UDP bridge open")
				}
			})
		})
	}
}

func TestPack03MultiPeerPlanAndReadbackCompatibility(t *testing.T) {
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	a, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	d := desiredConfiguration(private.PublicKey(), a.PublicKey(), 1, now.Add(time.Minute))
	single, err := buildTunnelPlan(d, private, private.PublicKey().String(), now)
	if err != nil {
		t.Fatal(err)
	}
	legacy := single
	legacy.Peers = nil
	if !reflect.DeepEqual(legacy.Readback(), single.Readback()) || len(single.Peers) != 1 || single.Peer.PublicKey != a.PublicKey().String() {
		t.Fatalf("legacy peer representation diverged: %+v", single.Readback())
	}
	d.WireGuard.Addresses = append(d.WireGuard.Addresses, "fd09::2/128")
	d.WireGuard.Routes = append(d.WireGuard.Routes, "fd10::/64")
	d.NetworkLeases[0].CIDRs = append(d.NetworkLeases[0].CIDRs, "fd10::/64")
	p := WireGuardPeer{RuntimeID: "gateway-b", PublicKey: b.PublicKey().String(), EndpointHost: "2001:db8::2", EndpointPort: 51820, AllowedIPs: []string{"fd10::/64"}}
	d.WireGuard.Peers = append(d.WireGuard.Peers, p)
	plan, err := buildTunnelPlan(d, private, private.PublicKey().String(), now)
	if err != nil {
		t.Fatal(err)
	}
	state := plan.Readback()
	if len(state.Peers) != 2 || state.Peer.PublicKey != "" || state.Peers[1].Endpoint != "[2001:db8::2]:51820" ||
		strings.Count(string(renderWireGuardConfig(plan)), "[Peer]") != 2 {
		t.Fatalf("unexpected multipath plan: %+v", state)
	}
	d.WireGuard.Peers[1].AllowedIPs = []string{"10.20.0.0/24"}
	if _, err := buildTunnelPlan(d, private, private.PublicKey().String(), now); err == nil {
		t.Fatal("overlapping peer grants accepted")
	}
}

func TestPack03PathReceiptUsesCompactContract(t *testing.T) {
	now := time.Now()
	in := WireGuardPathReadback{Version: WireGuardPathVersion, Observations: []WireGuardPathObservation{{
		Scope: WireGuardPathScope{DeploymentID: "hidden", PairID: "pair-a", PolicyEpoch: 2},
		Mode:  "relay_tls_tcp", RelayID: "relay-a", ObservedAt: now,
	}}}
	encoded, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("hidden")) || !bytes.Contains(encoded, []byte(`"peers"`)) {
		t.Fatalf("unexpected path receipt: %s", encoded)
	}
	var out WireGuardPathReadback
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	got := out.Observations[0]
	if got.Scope.PairID != "pair-a" || got.Scope.PolicyEpoch != 2 || got.RelayID != "relay-a" || !got.ObservedAt.Equal(now) {
		t.Fatalf("unexpected observation %+v", got)
	}
}
