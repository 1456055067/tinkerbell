package smee

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"strings"
	"time"

	"dario.cat/mergo"
	"github.com/go-logr/logr"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/tinkerbell/tinkerbell/api/v1alpha1/tinkerbell"
	"github.com/tinkerbell/tinkerbell/pkg/constant"
	"github.com/tinkerbell/tinkerbell/pkg/data"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp/handler/proxy"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp/handler/reservation"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp/server"
	"github.com/tinkerbell/tinkerbell/smee/internal/ipxe/binary"
	"github.com/tinkerbell/tinkerbell/smee/internal/ipxe/script"
	"github.com/tinkerbell/tinkerbell/smee/internal/iso"
	"github.com/tinkerbell/tinkerbell/smee/internal/metric"
	"github.com/tinkerbell/tinkerbell/smee/internal/syslog"
	"golang.org/x/sync/errgroup"
)

// MetricsRegistry returns the Prometheus registry that contains all Smee metrics.
// It can be used to serve Smee metrics on a dedicated endpoint (e.g. /smee/metrics).
func MetricsRegistry() *prometheus.Registry {
	return metric.Registry
}

// BackendReader is the interface for getting data from a backend.
type BackendReader interface {
	FilterHardware(ctx context.Context, opts data.HardwareFilter) (*tinkerbell.Hardware, error)
}

const (
	DHCPModeProxy       DHCPMode = "proxy"
	DHCPModeReservation DHCPMode = "reservation"
	DHCPModeAutoProxy   DHCPMode = "auto-proxy"
	// isoMagicString comes from the HookOS repo and is used to patch the HookOS ISO image.
	// ref: https://github.com/tinkerbell/hook/blob/main/linuxkit-templates/hook.template.yaml
	isoMagicString = `464vn90e7rbj08xbwdjejmdf4it17c5zfzjyfhthbh19eij201hjgit021bmpdb9ctrc87x2ymc8e7icu4ffi15x1hah9iyaiz38ckyap8hwx2vt5rm44ixv4hau8iw718q5yd019um5dt2xpqqa2rjtdypzr5v1gun8un110hhwp8cex7pqrh2ivh0ynpm4zkkwc8wcn367zyethzy7q8hzudyeyzx3cgmxqbkh825gcak7kxzjbgjajwizryv7ec1xm2h0hh7pz29qmvtgfjj1vphpgq1zcbiiehv52wrjy9yq473d9t1rvryy6929nk435hfx55du3ih05kn5tju3vijreru1p6knc988d4gfdz28eragvryq5x8aibe5trxd0t6t7jwxkde34v6pj1khmp50k6qqj3nzgcfzabtgqkmeqhdedbvwf3byfdma4nkv3rcxugaj2d0ru30pa2fqadjqrtjnv8bu52xzxv7irbhyvygygxu1nt5z4fh9w1vwbdcmagep26d298zknykf2e88kumt59ab7nq79d8amnhhvbexgh48e8qc61vq2e9qkihzt1twk1ijfgw70nwizai15iqyted2dt9gfmf2gg7amzufre79hwqkddc1cd935ywacnkrnak6r7xzcz7zbmq3kt04u2hg1iuupid8rt4nyrju51e6uejb2ruu36g9aibmz3hnmvazptu8x5tyxk820g2cdpxjdij766bt2n3djur7v623a2v44juyfgz80ekgfb9hkibpxh3zgknw8a34t4jifhf116x15cei9hwch0fye3xyq0acuym8uhitu5evc4rag3ui0fny3qg4kju7zkfyy8hwh537urd5uixkzwu5bdvafz4jmv7imypj543xg5em8jk8cgk7c4504xdd5e4e71ihaumt6u5u2t1w7um92fepzae8p0vq93wdrd1756npu1pziiur1payc7kmdwyxg3hj5n4phxbc29x0tcddamjrwt260b0w`

	// Defaults consumers can use.
	DefaultTFFTPPort       = 69
	DefaultTFFTPBlockSize  = 512
	DefaultTFFTPSinglePort = true
	DefaultTFFTPTimeout    = 10 * time.Second
	DefaultDHCPPort        = 67
	DefaultSyslogPort      = 514
	DefaultTinkServerPort  = 42113

	IPXEBinaryURI = "/ipxe/binary/"
	IPXEScriptURI = "/ipxe/script/"
	ISOURI        = "/iso/"
)

type DHCPMode string

func (d DHCPMode) String() string {
	return string(d)
}

func (d *DHCPMode) Set(s string) error {
	switch strings.ToLower(s) {
	case string(DHCPModeProxy), string(DHCPModeReservation), string(DHCPModeAutoProxy):
		*d = DHCPMode(s)
		return nil
	default:
		return fmt.Errorf("invalid DHCP mode: %q, must be one of [%s, %s, %s]", s, DHCPModeReservation, DHCPModeProxy, DHCPModeAutoProxy)
	}
}

func (d *DHCPMode) Type() string {
	return "dhcp-mode"
}

// Config is the configuration for the Smee service.
type Config struct {
	// Backend is the backend to use for getting data.
	Backend BackendReader
	// DHCP is the configuration for the DHCP service.
	DHCP DHCP
	// DHCPv6 is the configuration for the experimental DHCPv6 service.
	// Disabled by default; opt in only when the reservation handler is
	// active (proxy / auto-proxy v6 are not yet implemented).
	DHCPv6 DHCPv6
	// IPXE is the configuration for the iPXE service.
	IPXE IPXE
	// ISO is the configuration for the ISO service.
	ISO ISO
	// OTEL is the configuration for OpenTelemetry.
	OTEL OTEL
	// Syslog is the configuration for the syslog service.
	Syslog Syslog
	// TFTP is the configuration for the TFTP service.
	TFTP TFTP
	// TinkServer is the configuration for the Tinkerbell server.
	TinkServer TinkServer
	// TLS is the configuration for TLS.
	TLS TLS
}

type Syslog struct {
	// BindAddr is the local address to which to bind the syslog server.
	BindAddr netip.Addr
	// BindPort is the local port to which to bind the syslog server.
	BindPort uint16
	// Enabled is a flag to enable or disable the syslog server.
	Enabled bool
}

type TFTP struct {
	// BindAddr is the local address to which to bind the TFTP server.
	BindAddr netip.Addr
	// BindPort is the local port to which to bind the TFTP server.
	BindPort uint16
	// BlockSize is the block size to use when serving TFTP requests.
	BlockSize int
	// SinglePort configures whether to use single-port TFTP mode.
	SinglePort bool
	// Timeout is the timeout for each serving each TFTP request.
	Timeout time.Duration
	// Enabled is a flag to enable or disable the TFTP server.
	Enabled bool
}

type IPXE struct {
	EmbeddedScriptPatch string
	HTTPBinaryServer    IPXEHTTPBinaryServer
	HTTPScriptServer    IPXEHTTPScriptServer

	// IPXEBinary are the options to use when serving iPXE binaries via TFTP or HTTP.
	IPXEBinary IPXEHTTPBinary
}

type IPXEHTTPBinaryServer struct {
	Enabled bool
}

type IPXEHTTPScriptServer struct {
	Enabled         bool
	Retries         int
	RetryDelay      int
	OSIEURL         *url.URL
	TrustedProxies  []string
	ExtraKernelArgs []string
	KernelName      string
	InitrdName      string
}

type DHCP struct {
	// Enabled configures whether the DHCP server is enabled.
	Enabled bool
	// EnableNetbootOptions configures whether sending netboot options is enabled.
	EnableNetbootOptions bool
	// Mode determines the behavior of the DHCP server.
	// See the DHCPMode type for valid values.
	Mode DHCPMode
	// BindAddr is the local address to which to bind the DHCP server and listen for DHCP packets.
	BindAddr netip.Addr
	BindPort uint16
	// BindInterface is the local interface to which to bind the DHCP server and listen for DHCP packets.
	BindInterface string
	// IPForPacket is the IP address to use in the DHCP packet for DHCP option 54.
	IPForPacket netip.Addr
	// SyslogIP is the IP address to use in the DHCP packet for DHCP option 7.
	SyslogIP netip.Addr
	// TFTPIP is the IP address to use in the DHCP packet for DHCP option 66.
	TFTPIP netip.Addr
	// TFTPPort is the port to use in the DHCP packet for DHCP option 66.
	TFTPPort uint16
	// IPXEHTTPBinaryURL is the URL to the iPXE binary server serving via HTTP.
	IPXEHTTPBinaryURL *url.URL
	// IPXEHTTPScript is the URL to the iPXE script to use.
	IPXEHTTPScript IPXEHTTPScript
}

// DHCPv6 carries the v6-side knobs for the experimental DHCPv6
// listener. Kept separate from DHCP because the v6 path doesn't share
// the v4 siaddr / IPForPacket / TFTP concepts — DHCPv6 has no siaddr,
// and (for our reservation handler) the boot URL goes into Option 59
// directly. Everything that IS shared (the HTTP iPXE binary URL, the
// HTTP iPXE script URL, the backend) is reused from DHCP rather than
// duplicated here.
//
// Mirrors the v4 DHCP shape (netip.Addr + uint16) so the existing
// ntip.Addr flag-value adapter works without a custom shim.
type DHCPv6 struct {
	// Enabled toggles the v6 listener. Defaults to false — operators
	// opt in only after confirming the reservation handler is the
	// active v4 mode and the listening interface supports v6
	// multicast joins.
	Enabled bool
	// BindAddr is the IPv6 listen address. Zero value → unspecified
	// ([::]); start() resolves to [::]:BindPort.
	BindAddr netip.Addr
	// BindPort is the listen port. Zero → 547 (the standard DHCPv6
	// server port). Joining the canonical multicast groups
	// (ff02::1:2, ff05::1:3) is gated on BindPort == 547 — anything
	// else is treated as a test/dev binding.
	BindPort uint16
	// BindInterface is the interface name the listener joins multicast
	// groups on (required when binding the wildcard on port 547).
	BindInterface string
}

type IPXEHTTPBinary struct {
	// InjectMacAddrFormat is the format to use when injecting the mac address into the iPXE binary URL.
	// Valid values are "colon", "dot", "dash", "no-delimiter", and "empty".
	// For example, colon: http://1.2.3.4/ipxe/ipxe.efi -> http://1.2.3.4/ipxe/40:15:ff:89:cc:0e/ipxe.efi
	InjectMacAddrFormat constant.MACFormat
	// IPXEArchMapping will override the default architecture to binary mapping.
	IPXEArchMapping map[iana.Arch]constant.IPXEBinary
}

type IPXEHTTPScript struct {
	URL *url.URL
	// InjectMacAddress will prepend the hardware mac address to the ipxe script URL file name.
	// For example: http://1.2.3.4/my/loc/auto.ipxe -> http://1.2.3.4/my/loc/40:15:ff:89:cc:0e/auto.ipxe
	// Setting this to false is useful when you are not using the auto.ipxe script in Smee.
	InjectMacAddress bool
}

type OTEL struct {
	Endpoint         string
	InsecureEndpoint bool
}

type ISO struct {
	Enabled           bool
	UpstreamURL       *url.URL
	PatchMagicString  string
	StaticIPAMEnabled bool
}

type TinkServer struct {
	UseTLS      bool
	InsecureTLS bool
	AddrPort    string
}

type TLS struct {
	Certs []tls.Certificate
}

// NewConfig is a constructor for the Config struct. It will set default values for the Config struct.
// Boolean fields are not set-able via c. To set boolean, modify the returned Config struct.
func NewConfig(c Config, publicIP netip.Addr) *Config {
	defaults := &Config{
		DHCP: DHCP{
			Enabled:              true,
			EnableNetbootOptions: true,
			Mode:                 DHCPModeReservation,
			BindAddr:             netip.MustParseAddr("0.0.0.0"),
			BindPort:             DefaultDHCPPort,
			BindInterface:        "",
			IPXEHTTPBinaryURL: &url.URL{
				Scheme: "http",
				Path:   IPXEBinaryURI,
			},
			IPXEHTTPScript: IPXEHTTPScript{
				URL: &url.URL{
					Scheme: "http",
					Path:   path.Join(IPXEScriptURI, "auto.ipxe"),
				},
				InjectMacAddress: true,
			},
			TFTPPort: DefaultTFFTPPort,
		},
		IPXE: IPXE{
			EmbeddedScriptPatch: "",
			HTTPBinaryServer: IPXEHTTPBinaryServer{
				Enabled: true,
			},
			HTTPScriptServer: IPXEHTTPScriptServer{
				Enabled:         true,
				Retries:         1,
				RetryDelay:      1,
				OSIEURL:         &url.URL{},
				TrustedProxies:  []string{},
				ExtraKernelArgs: []string{},
			},
			IPXEBinary: IPXEHTTPBinary{
				InjectMacAddrFormat: constant.MacAddrFormatColon,
				IPXEArchMapping:     map[iana.Arch]constant.IPXEBinary{},
			},
		},
		ISO: ISO{
			Enabled:           false,
			UpstreamURL:       &url.URL{},
			PatchMagicString:  "",
			StaticIPAMEnabled: false,
		},
		OTEL: OTEL{
			Endpoint:         "",
			InsecureEndpoint: false,
		},
		Syslog: Syslog{
			BindAddr: publicIP,
			BindPort: DefaultSyslogPort,
			Enabled:  true,
		},
		TFTP: TFTP{
			BindAddr:   publicIP,
			BindPort:   DefaultTFFTPPort,
			BlockSize:  DefaultTFFTPBlockSize,
			SinglePort: DefaultTFFTPSinglePort,
			Timeout:    DefaultTFFTPTimeout,
			Enabled:    true,
		},
		TinkServer: TinkServer{},
	}

	if err := mergo.Merge(defaults, &c, mergo.WithTransformers(&c)); err != nil {
		panic(fmt.Sprintf("failed to merge config: %v", err))
	}

	return defaults
}

// InitMetrics initializes only Smee's Prometheus metrics (DHCP counters,
// discover/job histograms, etc.) without initializing OpenTelemetry.
// Use this when OTel has already been initialized at a higher level (e.g.
// by the consolidated tinkerbell binary) to avoid overwriting the global
// tracer provider.
func (c *Config) InitMetrics() {
	metric.Init()
}

// BinaryHandler returns an http.Handler that serves iPXE binaries.
// Returns nil if the iPXE HTTP binary server is disabled.
func (c *Config) BinaryHandler(log logr.Logger) http.Handler {
	if !c.IPXE.HTTPBinaryServer.Enabled {
		return nil
	}
	return http.HandlerFunc(binary.Handler{Log: log, Patch: []byte(c.IPXE.EmbeddedScriptPatch)}.Handle)
}

// ScriptHandler returns an http.Handler that serves iPXE scripts.
// Returns nil if the iPXE HTTP script server is disabled.
func (c *Config) ScriptHandler(log logr.Logger) http.Handler {
	if !c.IPXE.HTTPScriptServer.Enabled {
		return nil
	}
	jh := script.Handler{
		Logger:                log,
		Backend:               c.Backend,
		OSIEURL:               c.IPXE.HTTPScriptServer.OSIEURL.String(),
		ExtraKernelParams:     c.IPXE.HTTPScriptServer.ExtraKernelArgs,
		PublicSyslogFQDN:      c.DHCP.SyslogIP.String(),
		TinkServerTLS:         c.TinkServer.UseTLS,
		TinkServerInsecureTLS: c.TinkServer.InsecureTLS,
		TinkServerGRPCAddr:    c.TinkServer.AddrPort,
		IPXEScriptRetries:     c.IPXE.HTTPScriptServer.Retries,
		IPXEScriptRetryDelay:  c.IPXE.HTTPScriptServer.RetryDelay,
		StaticIPXEEnabled:     (c.DHCP.Mode == DHCPModeAutoProxy),
		KernelName:            c.IPXE.HTTPScriptServer.KernelName,
		InitrdName:            c.IPXE.HTTPScriptServer.InitrdName,
	}
	return jh.HandlerFunc()
}

// ISOHandler returns an http.Handler that serves patched ISO images.
// Returns nil, nil if the ISO server is disabled.
func (c *Config) ISOHandler(log logr.Logger) (http.Handler, error) {
	if !c.ISO.Enabled {
		return nil, nil
	}
	ih := iso.Handler{
		Logger:  log,
		Backend: c.Backend,
		Patch: iso.Patch{
			KernelParams: iso.KernelParams{
				ExtraParams:        c.IPXE.HTTPScriptServer.ExtraKernelArgs,
				Syslog:             c.DHCP.SyslogIP.String(),
				TinkServerTLS:      c.TinkServer.UseTLS,
				TinkServerGRPCAddr: c.TinkServer.AddrPort,
			},
			MagicString: func() string {
				if c.ISO.PatchMagicString == "" {
					return isoMagicString
				}
				return c.ISO.PatchMagicString
			}(),
			SourceISO:         c.ISO.UpstreamURL.String(),
			StaticIPAMEnabled: c.ISO.StaticIPAMEnabled,
		},
	}
	h, err := ih.HandlerFunc()
	if err != nil {
		return nil, fmt.Errorf("failed to create iso handler: %w", err)
	}
	return h, nil
}

// Start will run Smee non-HTTP services (DHCP, TFTP, syslog).
// HTTP serving is handled externally by the HTTP server.
func (c *Config) Start(ctx context.Context, log logr.Logger) error {
	if c.Backend == nil {
		return errors.New("no backend provided")
	}
	if c.noServicesEnabled() {
		return errors.New("all Smee services are disabled (DHCP, TFTP, syslog, iPXE binary, iPXE script, ISO)")
	}

	g, ctx := errgroup.WithContext(ctx)
	// syslog
	if c.Syslog.Enabled {
		addr := netip.AddrPortFrom(c.Syslog.BindAddr, c.Syslog.BindPort)
		if !addr.IsValid() {
			return fmt.Errorf("invalid syslog bind address: IP: %v, Port: %v", addr.Addr(), addr.Port())
		}
		log.Info("starting syslog server", "bindAddr", addr)
		g.Go(func() error {
			if err := syslog.StartReceiver(ctx, log, addr.String(), 1); err != nil {
				log.Error(err, "syslog server failure")
				return err
			}
			<-ctx.Done()
			log.Info("syslog server stopped")
			return nil
		})
	}

	// tftp
	if c.TFTP.Enabled {
		addrPort := netip.AddrPortFrom(c.TFTP.BindAddr, c.TFTP.BindPort)
		if !addrPort.IsValid() {
			return fmt.Errorf("invalid TFTP bind address: IP: %v, Port: %v", addrPort.Addr(), addrPort.Port())
		}
		tftpHandler := binary.TFTP{
			Log:                  log,
			EnableTFTPSinglePort: c.TFTP.SinglePort,
			Addr:                 addrPort,
			Timeout:              c.TFTP.Timeout,
			Patch:                []byte(c.IPXE.EmbeddedScriptPatch),
			BlockSize:            c.TFTP.BlockSize,
		}

		log.Info("starting tftp server", "bindAddr", addrPort.String())
		g.Go(func() error {
			return tftpHandler.ListenAndServe(ctx)
		})
	}

	// dhcp serving
	var dhcpHandlerInst server.Handler
	if c.DHCP.Enabled {
		dh, err := c.dhcpHandler(log)
		if err != nil {
			return fmt.Errorf("failed to create dhcp listener: %w", err)
		}
		dhcpHandlerInst = dh
		dhcpAddrPort := netip.AddrPortFrom(c.DHCP.BindAddr, c.DHCP.BindPort)
		if !dhcpAddrPort.IsValid() {
			return fmt.Errorf("invalid DHCP bind address: IP: %v, Port: %v", dhcpAddrPort.Addr(), dhcpAddrPort.Port())
		}
		log.Info("starting dhcp server", "bindAddr", dhcpAddrPort)
		g.Go(func() error {
			conn, err := server4.NewIPv4UDPConn(c.DHCP.BindInterface, net.UDPAddrFromAddrPort(dhcpAddrPort))
			if err != nil {
				return err
			}
			defer conn.Close()
			ds := &server.DHCP{Logger: log, Conn: conn, Handlers: []server.Handler{dh}}

			return ds.Serve(ctx)
		})
	}

	// dhcpv6 serving — experimental. Only wires up when the v4 dhcp
	// handler instance also implements server.HandlerV6 (currently
	// just reservation mode). Proxy/auto-proxy v6 is a separate
	// workstream — RFC 5970 proxy DHCPv6 has subtle giaddr/relay
	// semantics that warrant their own pass.
	if c.DHCPv6.Enabled {
		v6h, ok := dhcpHandlerInst.(server.HandlerV6)
		switch {
		case dhcpHandlerInst == nil:
			log.Info("dhcpv6 enabled but v4 dhcp handler not initialized; v6 listener will not start")
		case !ok:
			log.Info("dhcpv6 enabled but the configured v4 handler does not implement HandlerV6 (only reservation mode is supported for v6 today); v6 listener will not start", "mode", c.DHCP.Mode)
		default:
			// Zero values fall back to [::]:547 — the DHCPv6 server
			// well-known address/port. Coercing here rather than at
			// the flag layer keeps the bare struct usable for tests.
			ip := c.DHCPv6.BindAddr
			if !ip.IsValid() {
				ip = netip.IPv6Unspecified()
			}
			port := c.DHCPv6.BindPort
			if port == 0 {
				port = 547
			}
			bindAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
			log.Info("starting dhcpv6 server", "bindAddr", bindAddr, "iface", c.DHCPv6.BindInterface)
			g.Go(func() error {
				sv6, err := server.NewServerV6(c.DHCPv6.BindInterface, bindAddr, v6h)
				if err != nil {
					return fmt.Errorf("failed to create dhcpv6 listener: %w", err)
				}
				sv6.Logger = log
				return sv6.Serve(ctx)
			})
		}
	}

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("failed running all Smee services: %w", err)
	}
	log.Info("smee is shutting down", "reason", ctx.Err())
	return nil
}

func (c *Config) dhcpHandler(log logr.Logger) (server.Handler, error) {
	// 1. create the handler
	// 2. create the backend
	// 3. add the backend to the handler
	tftpIP := netip.AddrPortFrom(c.DHCP.TFTPIP, c.DHCP.TFTPPort)
	if !tftpIP.IsValid() {
		return nil, fmt.Errorf("invalid TFTP bind address: IP: %v, Port: %v", tftpIP.Addr(), tftpIP.Port())
	}

	httpBinaryURL := *c.DHCP.IPXEHTTPBinaryURL

	httpScriptURL := c.DHCP.IPXEHTTPScript.URL

	if httpScriptURL == nil {
		return nil, errors.New("http ipxe script url is required")
	}
	if _, err := url.Parse(httpScriptURL.String()); err != nil {
		return nil, fmt.Errorf("invalid http ipxe script url: %w", err)
	}
	ipxeScript := func(*dhcpv4.DHCPv4) *url.URL {
		return httpScriptURL
	}
	if c.DHCP.IPXEHTTPScript.InjectMacAddress {
		ipxeScript = func(d *dhcpv4.DHCPv4) *url.URL {
			u := *httpScriptURL
			p := path.Base(u.Path)
			u.Path = path.Join(path.Dir(u.Path), d.ClientHWAddr.String(), p)
			return &u
		}
	}
	// v6 counterpart of ipxeScript. Same script URL, same optional
	// MAC injection — only the source of the MAC differs (DUID-LL/LLT
	// rather than the v4 ClientHWAddr field). Reuses dhcp.MacFromDUID
	// so the extraction logic stays in one place.
	ipxeScriptV6 := func(*dhcpv6.Message) *url.URL {
		return httpScriptURL
	}
	if c.DHCP.IPXEHTTPScript.InjectMacAddress {
		ipxeScriptV6 = func(m *dhcpv6.Message) *url.URL {
			u := *httpScriptURL
			mac := dhcp.MacFromDUID(m)
			if mac == nil {
				return &u
			}
			p := path.Base(u.Path)
			u.Path = path.Join(path.Dir(u.Path), mac.String(), p)
			return &u
		}
	}

	switch c.DHCP.Mode {
	case DHCPModeReservation:
		dh := &reservation.Handler{
			Backend: c.Backend,
			IPAddr:  c.DHCP.IPForPacket,
			Log:     log,
			Netboot: reservation.Netboot{
				IPXEBinServerTFTP:   tftpIP,
				IPXEBinServerHTTP:   &httpBinaryURL,
				IPXEScriptURL:       ipxeScript,
				IPXEScriptURLV6:     ipxeScriptV6,
				Enabled:             c.DHCP.EnableNetbootOptions,
				InjectMacAddrFormat: c.IPXE.IPXEBinary.InjectMacAddrFormat,
				IPXEArchMapping:     c.IPXE.IPXEBinary.IPXEArchMapping,
			},
			OTELEnabled: true,
			SyslogAddr:  c.DHCP.SyslogIP,
		}
		return dh, nil
	case DHCPModeProxy:
		dh := &proxy.Handler{
			Backend: c.Backend,
			IPAddr:  c.DHCP.IPForPacket,
			Log:     log,
			Netboot: proxy.Netboot{
				IPXEBinServerTFTP:   tftpIP,
				IPXEBinServerHTTP:   &httpBinaryURL,
				IPXEScriptURL:       ipxeScript,
				Enabled:             c.DHCP.EnableNetbootOptions,
				InjectMacAddrFormat: c.IPXE.IPXEBinary.InjectMacAddrFormat,
				IPXEArchMapping:     c.IPXE.IPXEBinary.IPXEArchMapping,
			},
			OTELEnabled:      true,
			AutoProxyEnabled: false,
		}
		return dh, nil
	case DHCPModeAutoProxy:
		dh := &proxy.Handler{
			Backend: c.Backend,
			IPAddr:  c.DHCP.IPForPacket,
			Log:     log,
			Netboot: proxy.Netboot{
				IPXEBinServerTFTP:   tftpIP,
				IPXEBinServerHTTP:   &httpBinaryURL,
				IPXEScriptURL:       ipxeScript,
				Enabled:             c.DHCP.EnableNetbootOptions,
				InjectMacAddrFormat: c.IPXE.IPXEBinary.InjectMacAddrFormat,
				IPXEArchMapping:     c.IPXE.IPXEBinary.IPXEArchMapping,
			},
			OTELEnabled:      true,
			AutoProxyEnabled: true,
		}
		return dh, nil
	}

	return nil, errors.New("invalid dhcp mode")
}

// Transformer for merging the netip.IPPort and logr.Logger structs.
func (c *Config) Transformer(typ reflect.Type) func(dst, src reflect.Value) error {
	var zeroUint16 uint16
	var zeroInt int
	var zeroDuration time.Duration
	switch typ {
	case reflect.TypeOf(logr.Logger{}):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				isZero := src.MethodByName("GetSink")
				result := isZero.Call(nil)
				if result[0].IsNil() {
					dst.Set(src)
				}
			}
			return nil
		}
	case reflect.TypeOf(netip.AddrPort{}):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				v, ok := src.Interface().(netip.AddrPort)
				if ok && (v != netip.AddrPort{}) {
					dst.Set(src)
				}
			}
			return nil
		}
	case reflect.TypeOf(netip.Addr{}):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				v, ok := src.Interface().(netip.Addr)
				if ok && (v.Compare(netip.Addr{}) != 0) {
					dst.Set(src)
				}
			}
			return nil
		}
	case reflect.TypeOf(zeroUint16):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				v, ok := src.Interface().(uint16)
				if ok && v != 0 {
					dst.Set(src)
				}
			}
			return nil
		}
	case reflect.TypeOf(zeroInt):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				v, ok := src.Interface().(int)
				if ok && v != 0 {
					dst.Set(src)
				}
			}
			return nil
		}
	case reflect.TypeOf(zeroDuration):
		return func(dst, src reflect.Value) error {
			if dst.CanSet() {
				v, ok := src.Interface().(time.Duration)
				if ok && v != 0 {
					dst.Set(src)
				}
			}
			return nil
		}
	}
	return nil
}

func (c *Config) noServicesEnabled() bool {
	return !c.DHCP.Enabled && !c.TFTP.Enabled && !c.Syslog.Enabled && !c.ISO.Enabled && !c.IPXE.HTTPBinaryServer.Enabled && !c.IPXE.HTTPScriptServer.Enabled
}
