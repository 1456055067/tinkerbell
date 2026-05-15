package reservation

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/tinkerbell/tinkerbell/api/v1alpha1/tinkerbell"
	"github.com/tinkerbell/tinkerbell/pkg/data"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp"
	"golang.org/x/net/ipv6"
)

// v6Backend is a minimal BackendReader returning a happy-path Hardware
// CR for any MAC, optionally tagged as not-found for the drop-path tests.
// Mirrors mockBackend (used by the v4 suite) but pared down to just what
// the v6 handler needs to exercise — no netboot script URLs, no
// arch-mapping overrides, etc., since the v6 path doesn't currently
// inspect them.
type v6Backend struct {
	notFound bool
}

// FilterHardware echoes back the queried MAC as the only interface's
// DHCP MAC. The handler's readBackend calls dhcp.ConvertByMac after
// this, which validates the queried MAC matches an interface — any
// hardcoded value here would cause "successful lookup but no matching
// interface", which the handler then drops silently. Echoing the
// filter's MAC keeps every test's happy path actually happy.
func (b *v6Backend) FilterHardware(_ context.Context, opts data.HardwareFilter) (*tinkerbell.Hardware, error) {
	if b.notFound {
		return nil, hwNotFoundError{}
	}
	mac, err := net.ParseMAC(opts.ByMACAddress)
	if err != nil {
		return nil, err
	}
	allow := true
	return &tinkerbell.Hardware{
		Spec: tinkerbell.HardwareSpec{
			Interfaces: []tinkerbell.Interface{{
				DHCP: &tinkerbell.DHCP{
					MAC: mac.String(),
					IP: &tinkerbell.IP{
						Address: "192.168.1.100",
						Netmask: "255.255.255.0",
						Gateway: "192.168.1.1",
						Family:  4,
					},
					Hostname: "v6-test",
				},
				Netboot: &tinkerbell.Netboot{AllowPXE: &allow},
			}},
		},
	}, nil
}

// runSolicitRoundTripV6 wires a real UDPv6 socket pair, sends pkt
// from the client side, hands the parsed message to h.HandleV6, and
// returns the parsed response (or an error if no reply arrives inside
// 2s). Heavyweight on purpose — matches the existing v4 tests'
// real-socket pattern so reviewers see one mental model for both.
func runSolicitRoundTripV6(t *testing.T, h *Handler, pkt *dhcpv6.Message) (*dhcpv6.Message, error) {
	t.Helper()
	if _, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skipf("no v6 loopback on this host: %v", err)
	}

	srvConn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatalf("server listen: %v", err)
	}
	defer srvConn.Close()
	srvAddr := srvConn.LocalAddr().(*net.UDPAddr)

	cliConn, err := net.DialUDP("udp6", nil, srvAddr)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer cliConn.Close()
	if _, err := cliConn.Write(pkt.ToBytes()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	if err := srvConn.SetReadDeadline(deadline); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	rbuf := make([]byte, 4096)
	n, peer, err := srvConn.ReadFromUDP(rbuf)
	if err != nil {
		return nil, err
	}
	parsed, err := dhcpv6.FromBytes(rbuf[:n])
	if err != nil {
		return nil, err
	}

	h.HandleV6(context.Background(), ipv6.NewPacketConn(srvConn), dhcp.PacketV6{
		Peer: peer,
		Pkt:  parsed,
		Md:   &dhcp.Metadata{},
	})

	if err := cliConn.SetReadDeadline(deadline); err != nil {
		t.Fatalf("client set read deadline: %v", err)
	}
	n, err = cliConn.Read(rbuf)
	if err != nil {
		return nil, err
	}
	resp, err := dhcpv6.FromBytes(rbuf[:n])
	if err != nil {
		return nil, err
	}
	msg, ok := resp.(*dhcpv6.Message)
	if !ok {
		t.Fatalf("expected *dhcpv6.Message, got %T", resp)
	}
	return msg, nil
}

func mustMACR(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

func TestHandleV6_SolicitProducesAdvertise(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:42")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}

	adv, err := runSolicitRoundTripV6(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if adv.MessageType != dhcpv6.MessageTypeAdvertise {
		t.Fatalf("expected Advertise, got %s", adv.MessageType)
	}
	if adv.TransactionID != solicit.TransactionID {
		t.Errorf("xid mismatch: got %v want %v", adv.TransactionID, solicit.TransactionID)
	}
	if cid := adv.Options.ClientID(); cid == nil {
		t.Error("Advertise missing Client ID")
	}
	if sid := adv.Options.ServerID(); sid == nil {
		t.Error("Advertise missing Server ID")
	}
}

func TestHandleV6_NoMACBearingDUID_DropsSilently(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:43")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDUUID{UUID: [16]byte{1, 2, 3, 4}}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}
	if _, err := runSolicitRoundTripV6(t, h, solicit); err == nil {
		t.Fatal("expected timeout / no-reply; got a reply")
	}
}

func TestHandleV6_HardwareNotFound_DropsSilently(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:44")
	h := &Handler{
		Backend: &v6Backend{notFound: true},
		Log:     logr.Discard(),
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}
	if _, err := runSolicitRoundTripV6(t, h, solicit); err == nil {
		t.Fatal("expected timeout / no-reply when hardware not found; got a reply")
	}
}

func buildRequest(t *testing.T, mac net.HardwareAddr) *dhcpv6.Message {
	t.Helper()
	m, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	m.MessageType = dhcpv6.MessageTypeRequest
	m.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: mac,
	}))
	m.AddOption(dhcpv6.OptServerID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}))
	m.AddOption(dhcpv6.OptClientArchType(iana.EFI_X86_64_HTTP))
	return m
}

func TestHandleV6_RequestProducesReply(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:50")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
	}
	req := buildRequest(t, mac)
	reply, err := runSolicitRoundTripV6(t, h, req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if reply.MessageType != dhcpv6.MessageTypeReply {
		t.Fatalf("expected Reply, got %s", reply.MessageType)
	}
	if reply.Options.ClientID() == nil {
		t.Error("Reply missing Client ID")
	}
	if reply.Options.ServerID() == nil {
		t.Error("Reply missing Server ID")
	}
}

func TestHandleV6_Release_NoResponse(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:51")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
	}
	rel, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatal(err)
	}
	rel.MessageType = dhcpv6.MessageTypeRelease
	rel.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: mac,
	}))
	if _, err := runSolicitRoundTripV6(t, h, rel); err == nil {
		t.Fatal("expected no reply to Release; got one")
	}
}

func TestHandleV6_AdvertiseHasBootURL_WhenNetbootEnabled(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:60")
	httpBase, _ := url.Parse("http://[fd00::1]:7171/ipxe")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
		Netboot: Netboot{
			Enabled:           true,
			IPXEBinServerHTTP: httpBase,
		},
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithOption(&dhcpv6.OptVendorClass{
			EnterpriseNumber: 343,
			Data:             [][]byte{[]byte("HTTPClient:Arch:00016")},
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatal(err)
	}
	adv, err := runSolicitRoundTripV6(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	got := adv.Options.BootFileURL()
	want := "http://[fd00::1]:7171/ipxe/02:00:00:00:00:60/ipxe.efi"
	if got != want {
		t.Errorf("BootFileURL: got %q want %q", got, want)
	}
}

func TestHandleV6_AdvertiseLacksBootURL_WhenNetbootDisabled(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:61")
	httpBase, _ := url.Parse("http://[fd00::1]:7171/ipxe")
	h := &Handler{
		Backend: &v6Backend{},
		Log:     logr.Discard(),
		Netboot: Netboot{
			Enabled:           false,
			IPXEBinServerHTTP: httpBase,
		},
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithOption(&dhcpv6.OptVendorClass{
			EnterpriseNumber: 343,
			Data:             [][]byte{[]byte("HTTPClient:Arch:00016")},
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatal(err)
	}
	adv, err := runSolicitRoundTripV6(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if got := adv.Options.BootFileURL(); got != "" {
		t.Errorf("expected no BootFileURL with Netboot disabled; got %q", got)
	}
}
