package dhcp

import (
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/tinkerbell/tinkerbell/pkg/constant"
)

func solicit(t *testing.T, mods ...dhcpv6.Modifier) *dhcpv6.Message {
	t.Helper()
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	m, err := dhcpv6.NewSolicit(mac, mods...)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}
	return m
}

func TestNewInfoV6_Nil(t *testing.T) {
	got := NewInfoV6(nil)
	if got.Pkt != nil || got.Mac != nil || got.Arch != 0 {
		t.Fatalf("expected zero InfoV6 for nil pkt, got %+v", got)
	}
}

func TestNewInfoV6_PopulatesFields(t *testing.T) {
	m := solicit(t,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mustMAC(t, "aa:bb:cc:dd:ee:ff"),
		}),
		dhcpv6.WithUserClass([]byte("iPXE")),
		dhcpv6.WithOption(&dhcpv6.OptVendorClass{
			EnterpriseNumber: 343,
			Data:             [][]byte{[]byte("HTTPClient:Arch:00016:UNDI:003000")},
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)

	got := NewInfoV6(m)
	if got.ClientType != HTTPClient {
		t.Errorf("ClientType: got %q want HTTPClient", got.ClientType)
	}
	if got.UserClass != IPXE {
		t.Errorf("UserClass: got %q want iPXE", got.UserClass)
	}
	if got.Arch != iana.EFI_X86_64_HTTP {
		t.Errorf("Arch: got %v want EFI_X86_64_HTTP", got.Arch)
	}
	if got.IPXEBinary != constant.IPXEBinaryIPXEEFI {
		t.Errorf("IPXEBinary: got %q want ipxe.efi", got.IPXEBinary)
	}
	if got.IsNetbootClient != nil {
		t.Errorf("IsNetbootClient: got %v want nil", got.IsNetbootClient)
	}
	if got.Mac.String() != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("Mac: got %v want aa:bb:cc:dd:ee:ff", got.Mac)
	}
}

func TestNewInfoV6_DUID_UUID_yieldsNilMac(t *testing.T) {
	m := solicit(t,
		dhcpv6.WithClientID(&dhcpv6.DUIDUUID{UUID: [16]byte{1, 2, 3, 4}}),
	)
	got := NewInfoV6(m)
	if got.Mac != nil {
		t.Fatalf("expected nil Mac for DUID-UUID, got %v", got.Mac)
	}
}

func TestArchV6_MissingOption(t *testing.T) {
	if a := ArchV6(solicit(t)); a != iana.Arch(255) {
		t.Errorf("expected 255 sentinel for missing arch option, got %v", a)
	}
}

func TestClientTypeFromV6_Variants(t *testing.T) {
	tests := []struct {
		name string
		data string
		want ClientType
	}{
		{"http", "HTTPClient:Arch:00016", HTTPClient},
		{"pxe", "PXEClient:Arch:00007", PXEClient},
		{"empty", "", ""},
		{"junk", "not-a-netboot-client", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mods := []dhcpv6.Modifier{}
			if tc.data != "" {
				mods = append(mods, dhcpv6.WithOption(&dhcpv6.OptVendorClass{
					EnterpriseNumber: 343,
					Data:             [][]byte{[]byte(tc.data)},
				}))
			}
			if got := clientTypeFromV6(solicit(t, mods...)); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestIsNetbootClientV6_Errors(t *testing.T) {
	err := IsNetbootClientV6(solicit(t))
	if err == nil {
		t.Fatal("expected non-nil error for bare Solicit")
	}
	if !strings.Contains(err.Error(), "Vendor Class") {
		t.Errorf("missing Vendor Class error in %q", err.Error())
	}
	if !strings.Contains(err.Error(), "Arch Type") {
		t.Errorf("missing Arch Type error in %q", err.Error())
	}
}

func TestInfoV6_BootURL(t *testing.T) {
	httpBase, _ := url.Parse("http://[fd00::1]:7171/ipxe")
	scriptURL, _ := url.Parse("http://[fd00::1]:7171/auto.ipxe")
	mac := mustMAC(t, "02:00:00:00:00:99")

	tests := []struct {
		name     string
		info     InfoV6
		customUC UserClass
		want     string
	}{
		{
			"http_client_with_mac",
			InfoV6{ClientType: HTTPClient, IPXEBinary: constant.IPXEBinaryIPXEEFI, Mac: mac},
			"",
			"http://[fd00::1]:7171/ipxe/02:00:00:00:00:99/ipxe.efi",
		},
		{
			"http_client_no_mac",
			InfoV6{ClientType: HTTPClient, IPXEBinary: constant.IPXEBinaryIPXEEFI},
			"",
			"http://[fd00::1]:7171/ipxe/ipxe.efi",
		},
		{
			"tinkerbell_user_class_returns_script",
			InfoV6{UserClass: Tinkerbell, IPXEBinary: constant.IPXEBinaryIPXEEFI},
			"",
			"http://[fd00::1]:7171/auto.ipxe",
		},
		{
			"custom_user_class_matches_returns_script",
			InfoV6{UserClass: UserClass("mycorp-ipxe"), IPXEBinary: constant.IPXEBinaryIPXEEFI},
			UserClass("mycorp-ipxe"),
			"http://[fd00::1]:7171/auto.ipxe",
		},
		{
			"ipxe_user_class_returns_tftp",
			InfoV6{UserClass: IPXE, IPXEBinary: constant.IPXEBinaryIPXEEFI, Mac: mac},
			"",
			"tftp://[fd00::1]:69/02:00:00:00:00:99/ipxe.efi",
		},
		{
			"no_binary_no_url",
			InfoV6{ClientType: HTTPClient, Mac: mac},
			"",
			"",
		},
		{
			"unknown_client_falls_through",
			InfoV6{IPXEBinary: constant.IPXEBinaryIPXEEFI},
			"",
			"ipxe.efi",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.info.BootURL(tc.customUC, scriptURL, httpBase, "[fd00::1]:69")
			if got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}
