package dhcp

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/tinkerbell/tinkerbell/pkg/constant"
)

// InfoV6 holds parsed details about a DHCPv6 request. Parallel to Info
// (v4) — same fields, v6-shaped sources. The Mac field is best-effort:
// DHCPv6 identifies clients by DUID, and only DUID-LL and DUID-LLT
// expose a link-layer address. For DUID-EN, DUID-UUID, and unknown DUID
// types Mac is nil and the caller is expected to fall back to DUID-based
// Hardware lookup.
type InfoV6 struct {
	// Pkt is the inner client message. If the listener received a
	// relay-forwarded packet, NewInfoV6 decapsulates it before
	// populating the rest of the struct.
	Pkt *dhcpv6.Message
	// Arch is the client architecture from Option 61. iana.Arch values
	// are shared with v4, so the ArchToBootFile map (in dhcp.go) is
	// reused directly.
	Arch iana.Arch
	// Mac is the link-layer address extracted from the client's DUID
	// (Option 1). nil when the DUID has no MAC (DUID-EN, DUID-UUID,
	// or absent ClientID).
	Mac net.HardwareAddr
	// UserClass is the (first) entry in Option 15 (User Class).
	UserClass UserClass
	// ClientType is derived from Option 16 (Vendor Class) data —
	// either HTTPClient or PXEClient when the vendor-class data
	// starts with the respective ASCII prefix per RFC 5970, empty
	// otherwise.
	ClientType ClientType
	// IsNetbootClient returns nil if the client is a valid v6 netboot
	// client per RFC 5970. Otherwise it returns a descriptive error
	// joining every failed condition.
	IsNetbootClient error
	// IPXEBinary is the iPXE binary file to boot. Looked up via the
	// shared ArchToBootFile table.
	IPXEBinary constant.IPXEBinary
}

// ErrUnknownArchV6 is the v6 counterpart of ErrUnknownArch (option 93 →
// option 61 in v6).
var ErrUnknownArchV6 = fmt.Errorf("could not determine client architecture from option 61")

// NewInfoV6 parses pkt into an InfoV6. pkt may be either a plain
// dhcpv6.Message or a RelayMessage; in the latter case the innermost
// client message is used for option parsing. A nil pkt yields a zero
// InfoV6 (no panics; mirrors v4 NewInfo).
func NewInfoV6(pkt dhcpv6.DHCPv6) InfoV6 {
	i := InfoV6{}
	if pkt == nil {
		return i
	}
	// Relay agents wrap the client message in a RelayMessage; option
	// lookups on the outer relay won't find client options like
	// Vendor Class or Arch. DecapsulateRelayIndex(-1) returns the
	// innermost message regardless of nesting depth.
	inner := pkt
	if _, ok := pkt.(*dhcpv6.RelayMessage); ok {
		if u, err := dhcpv6.DecapsulateRelayIndex(pkt, -1); err == nil {
			inner = u
		}
	}
	msg, ok := inner.(*dhcpv6.Message)
	if !ok {
		// Should not happen for well-formed traffic, but don't crash.
		return i
	}
	i.Pkt = msg
	i.Arch = ArchV6(msg)
	i.Mac = MacFromDUID(msg)
	i.UserClass = userClassFromV6(msg)
	i.ClientType = clientTypeFromV6(msg)
	i.IsNetbootClient = IsNetbootClientV6(msg)
	if bin, found := ArchToBootFile()[i.Arch]; found {
		i.IPXEBinary = bin
	}
	return i
}

// ArchV6 returns the client architecture from DHCPv6 Option 61. When
// the option is absent or empty, returns iana.Arch(255) — same sentinel
// the v4 path uses for "unknown".
//
// Unlike v4 (where some Raspberry Pi firmware lies about its arch via
// option 93), DHCPv6 Pi support is uncommon and we don't carry the v4
// MAC-prefix workaround over until we see a concrete need.
func ArchV6(m *dhcpv6.Message) iana.Arch {
	archs := m.Options.ArchTypes()
	if len(archs) == 0 {
		return iana.Arch(255)
	}
	for _, a := range archs {
		if !strings.Contains(a.String(), "unknown") {
			return a
		}
	}
	return iana.Arch(255)
}

// MacFromDUID extracts the link-layer address from a client's DUID
// when the DUID type carries one. Returns nil otherwise.
//
// Hardware-CR lookup callers should treat a nil result as "no MAC
// available, fall back to DUID-based identification" — Windows clients
// often use DUID-UUID, and enterprise DUID-EN doesn't carry MAC either.
func MacFromDUID(m *dhcpv6.Message) net.HardwareAddr {
	cid := m.Options.ClientID()
	if cid == nil {
		return nil
	}
	switch d := cid.(type) {
	case *dhcpv6.DUIDLLT:
		return d.LinkLayerAddr
	case *dhcpv6.DUIDLL:
		return d.LinkLayerAddr
	default:
		return nil
	}
}

func userClassFromV6(m *dhcpv6.Message) UserClass {
	classes := m.Options.UserClasses()
	if len(classes) == 0 {
		return ""
	}
	// Multiple user-class entries are legal but unusual; first one is
	// what the v4 path effectively returns too.
	return UserClass(string(classes[0]))
}

// clientTypeFromV6 reads Option 16 (Vendor Class) and returns
// HTTPClient or PXEClient when the vendor-class data starts with the
// respective ASCII prefix (RFC 5970 §3). Empty when neither matches.
//
// Note: RFC 5970 doesn't strictly require the PXE Enterprise Number
// (343) — some firmware sets a vendor-specific enterprise number while
// still using the standard data prefix. We match on the data prefix
// only, mirroring the v4 behaviour of matching on Option 60 string
// prefix without enforcing any specific issuer.
func clientTypeFromV6(m *dhcpv6.Message) ClientType {
	vc := m.Options.VendorClasses()
	for _, oc := range vc {
		for _, datum := range oc.Data {
			s := string(datum)
			switch {
			case strings.HasPrefix(s, HTTPClient.String()):
				return HTTPClient
			case strings.HasPrefix(s, PXEClient.String()):
				return PXEClient
			}
		}
	}
	return ""
}

// BootURL returns the absolute URL to advertise in DHCPv6 Option 59
// (OPT_BOOTFILE_URL). Parallel to v4's Info.Bootfile but URL-only —
// DHCPv6 has no equivalent of the v4 `siaddr` + `file` split, so all
// transport choice happens in the URL scheme itself (http://, tftp://).
//
// Selection mirrors the v4 path's case ordering so dual-stack
// deployments emit consistent boot targets:
//
//  1. UserClass == Tinkerbell OR a configured custom UserClass — the
//     client has already chained into our iPXE; return ipxeScript.
//     Without this branch the client loops indefinitely.
//  2. ClientType == HTTPClient — modern UEFI firmware doing HTTP Boot
//     v6. Return `ipxeHTTPBinServer/<mac>/<binary>` so each NIC gets
//     a stable URL even on multi-homed clients.
//  3. UserClass == IPXE — older iPXE asking for the script via TFTP.
//     Synthesize a tftp:// URL pointing at the configured TFTP server.
//  4. Default — return the bare binary name. Used when none of the
//     above identify the client; callers usually combine this with a
//     pre-configured base URL.
//
// Returns the empty string when no URL can be constructed (no
// IPXEBinary and no script configured). Callers should treat empty
// as "don't include Option 59" rather than emitting a malformed URL.
func (i InfoV6) BootURL(customUC UserClass, ipxeScript, ipxeHTTPBinServer *url.URL, ipxeTFTPBinServer string) string {
	// Branch 1: client has already chained into our iPXE — point it
	// at the script so it doesn't bootloop. customUC lets operators
	// flag their fork of our iPXE under a private UserClass.
	if i.UserClass == Tinkerbell || (customUC != "" && i.UserClass == customUC) {
		if ipxeScript != nil {
			return ipxeScript.String()
		}
		return string(i.IPXEBinary)
	}
	// Branch 2: UEFI HTTP Boot v6 client asking for the iPXE binary.
	if i.ClientType == HTTPClient {
		return i.joinBootPath(ipxeHTTPBinServer)
	}
	// Branch 3: legacy iPXE asking via TFTP. Synthesize the tftp://
	// base on demand; configuration carries just the host:port.
	if i.UserClass == IPXE && ipxeTFTPBinServer != "" {
		base := &url.URL{Scheme: "tftp", Host: ipxeTFTPBinServer}
		return i.joinBootPath(base)
	}
	// Fall-through: bare binary name. Useful only when the deploy
	// has a default boot-server URL the firmware combines with this
	// relative path — most modern firmware needs a fully-qualified
	// URL, so this branch is essentially "we don't know enough yet".
	return string(i.IPXEBinary)
}

// joinBootPath appends `<mac>/<binary>` (or just `<binary>` for clients
// with no DUID-borne MAC) to base. Returns "" when there's no IPXEBinary
// to point at — callers treat empty as "don't include Option 59".
func (i InfoV6) joinBootPath(base *url.URL) string {
	if base == nil || i.IPXEBinary == "" {
		return ""
	}
	parts := []string{string(i.IPXEBinary)}
	if i.Mac != nil {
		parts = append([]string{i.Mac.String()}, parts...)
	}
	return base.JoinPath(parts...).String()
}

// IsNetbootClientV6 returns nil if pkt is a valid DHCPv6 netboot
// client per RFC 5970. Otherwise returns an error describing every
// condition that failed.
//
// A valid v6 netboot client has:
//  1. message type Solicit or Request (no Discover in v6);
//  2. Option 16 (Vendor Class) present with HTTPClient or PXEClient
//     in its data;
//  3. Option 61 (Client Architecture Type) present.
//
// We deliberately do NOT require Option 17 (Vendor-specific Information)
// or Option 1 (Client ID) here — Option 1 is mandatory for any DHCPv6
// message and would already have failed parsing if missing, and Option
// 17 is sometimes absent in conformant netboot exchanges.
func IsNetbootClientV6(m *dhcpv6.Message) error {
	var problems []string
	if m.MessageType != dhcpv6.MessageTypeSolicit && m.MessageType != dhcpv6.MessageTypeRequest {
		problems = append(problems, fmt.Sprintf("message type must be Solicit or Request, got %s", m.MessageType))
	}
	vc := m.Options.VendorClasses()
	if len(vc) == 0 {
		problems = append(problems, "option 16 (Vendor Class) not set")
	} else if clientTypeFromV6(m) == "" {
		problems = append(problems, "option 16 does not start with PXEClient or HTTPClient")
	}
	if len(m.Options.ArchTypes()) == 0 {
		problems = append(problems, "option 61 (Client Arch Type) not set")
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}
