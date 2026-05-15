package server

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	dp "github.com/tinkerbell/tinkerbell/smee/internal/dhcp"
	"golang.org/x/net/ipv6"
)

// recordingV6 is a minimal HandleV6 implementation: stash whatever
// arrives so the test can assert on it. We don't reply — the spike's
// scope is "the listener wakes up, parses, and dispatches".
type recordingV6 struct {
	mu  sync.Mutex
	got []dp.PacketV6
}

func (r *recordingV6) HandleV6(_ context.Context, _ *ipv6.PacketConn, p dp.PacketV6) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, p)
}

func (r *recordingV6) packets() []dp.PacketV6 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]dp.PacketV6, len(r.got))
	copy(out, r.got)
	return out
}

// TestServeV6_ReceivesSolicit binds the v6 listener on a high port on
// ::1 (no root needed, no multicast — we explicitly stay away from the
// well-known 547 path so the multicast-join branch in NewServerV6 stays
// dormant) and sends a hand-crafted Solicit to it. We assert the
// handler is invoked with the parsed message.
func TestServeV6_ReceivesSolicit(t *testing.T) {
	if _, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skipf("no v6 loopback on this host: %v", err)
	}

	addr := &net.UDPAddr{IP: net.IPv6loopback, Port: 0}
	rec := &recordingV6{}
	srv, err := NewServerV6("", addr, rec)
	if err != nil {
		t.Fatalf("NewServerV6: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverAddr := srv.Conn.LocalAddr().(*net.UDPAddr)
	go func() {
		_ = srv.Serve(ctx)
	}()

	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	solicit, err := dhcpv6.NewSolicit(mac)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}

	client, err := net.DialUDP("udp6", nil, serverAddr)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	if _, err := client.Write(solicit.ToBytes()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pkts := rec.packets(); len(pkts) > 0 {
			got := pkts[0]
			msg, ok := got.Pkt.(*dhcpv6.Message)
			if !ok {
				t.Fatalf("expected *dhcpv6.Message, got %T", got.Pkt)
			}
			if msg.MessageType != dhcpv6.MessageTypeSolicit {
				t.Fatalf("expected Solicit, got %v", msg.MessageType)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("handler was not invoked within 2s")
}
