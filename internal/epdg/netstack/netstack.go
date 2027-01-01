package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nicID tcpip.NICID = 1

// ErrClosed is returned when attempting to open sockets on a closed VirtualNIC.
var ErrClosed = errors.New("netstack: virtual NIC closed")

// VirtualNIC is a purely in-memory, per-SIM isolated TCP/UDP/IPv4/IPv6 network stack powered by gVisor.
// Zero host /dev/net/tun devices, zero host routing table modifications, zero CAP_NET_ADMIN needed,
// and 100% immune to overlapping IP subnets across multiple concurrent SIM cards!
type VirtualNIC struct {
	stack          *stack.Stack
	ep             *channel.Endpoint
	mtu            uint32
	ip4            netip.Addr
	ip6            netip.Addr
	closed         bool
	mu             sync.RWMutex
	outboundFilter func([]byte) []byte
	inboundFilter  func([]byte) []byte
	stopCh         chan struct{}
}

// Config specifies the inner IPv4 and/or IPv6 addresses assigned by the carrier's ePDG CP payload.
type Config struct {
	MTU  int
	IPv4 netip.Addr
	IPv6 netip.Addr
	// OutboundFilter (optional) inspects or transforms inner IP packets (e.g. IMS SIP Transport-Mode ESP wrapping)
	// right before they are sent to the ePDG tunnel. Returning nil drops/consumes the packet.
	OutboundFilter func(rawIP []byte) []byte
	// InboundFilter (optional) inspects or transforms inner IP packets decrypted from the ePDG tunnel
	// (e.g. IMS SIP Transport-Mode ESP decapsulation) before they enter this VirtualNIC's TCP/UDP stack.
	InboundFilter func(rawIP []byte) []byte
	// OnOutboundPacket is invoked whenever the per-SIM TCP/UDP stack emits an inner IP packet toward the ePDG.
	OnOutboundPacket func(rawIP []byte)
}

// New creates and configures an isolated userspace IPv4/IPv6 stack for a single SIM card.
func New(cfg Config) (*VirtualNIC, error) {
	mtu := uint32(cfg.MTU)
	if mtu < 1280 {
		mtu = 1400
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	ep := channel.New(512, mtu, "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, fmt.Errorf("netstack CreateNIC: %s", err)
	}

	var routes []tcpip.Route

	if cfg.IPv4.IsValid() && cfg.IPv4.Is4() {
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(cfg.IPv4, 32),
		}
		if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
			s.Close()
			return nil, fmt.Errorf("netstack AddProtocolAddress IPv4: %s", err)
		}
		routes = append(routes, tcpip.Route{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		})
	}

	if cfg.IPv6.IsValid() && cfg.IPv6.Is6() {
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(cfg.IPv6, 128),
		}
		if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
			s.Close()
			return nil, fmt.Errorf("netstack AddProtocolAddress IPv6: %s", err)
		}
		routes = append(routes, tcpip.Route{
			Destination: header.IPv6EmptySubnet,
			NIC:         nicID,
		})
	}

	s.SetRouteTable(routes)

	v := &VirtualNIC{
		stack:          s,
		ep:             ep,
		mtu:            mtu,
		ip4:            cfg.IPv4,
		ip6:            cfg.IPv6,
		outboundFilter: cfg.OutboundFilter,
		inboundFilter:  cfg.InboundFilter,
		stopCh:         make(chan struct{}),
	}

	if cfg.OnOutboundPacket != nil {
		go v.txLoop(cfg.OnOutboundPacket)
	}

	return v, nil
}

// SetFilters installs or clears userspace packet filters (such as IMS SIP RFC 3329 Transport-Mode IPsec).
func (v *VirtualNIC) SetFilters(outbound, inbound func([]byte) []byte) {
	v.mu.Lock()
	v.outboundFilter = outbound
	v.inboundFilter = inbound
	v.mu.Unlock()
}

func (v *VirtualNIC) txLoop(onPkt func([]byte)) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-v.stopCh
		cancel()
	}()

	for {
		pkt := v.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := append([]byte(nil), view.AsSlice()...)
		view.Release()
		pkt.DecRef()
		if len(raw) > 0 {
			v.mu.RLock()
			flt := v.outboundFilter
			v.mu.RUnlock()
			if flt != nil {
				raw = flt(raw)
			}
			if len(raw) > 0 {
				onPkt(raw)
			}
		}
	}
}

// InjectInbound delivers a decrypted inner IPv4 or IPv6 packet from the ePDG ESP tunnel into this SIM's stack.
func (v *VirtualNIC) InjectInbound(rawIP []byte) {
	if len(rawIP) < 20 {
		return
	}
	v.mu.RLock()
	closed := v.closed
	flt := v.inboundFilter
	v.mu.RUnlock()
	if closed {
		return
	}
	if flt != nil {
		rawIP = flt(rawIP)
		if len(rawIP) < 20 {
			return
		}
	}

	var proto tcpip.NetworkProtocolNumber
	switch rawIP[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}

	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), rawIP...)),
	})
	v.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

func (v *VirtualNIC) isClosed() bool {
	v.mu.RLock()
	closed := v.closed
	v.mu.RUnlock()
	return closed
}

// DialTCP opens an inner TCP connection (e.g., SIP-over-TCP to P-CSCF) inside this SIM's isolated tunnel.
func (v *VirtualNIC) DialTCP(ctx context.Context, localPort uint16, remote netip.AddrPort) (net.Conn, error) {
	if v.isClosed() {
		return nil, ErrClosed
	}
	fa, pn := toFullAddr(remote)
	if localPort == 0 {
		return gonet.DialContextTCP(ctx, v.stack, fa, pn)
	}
	var localIP netip.Addr
	if remote.Addr().Is6() && v.ip6.IsValid() {
		localIP = v.ip6
	} else if v.ip4.IsValid() {
		localIP = v.ip4
	}
	localFA := tcpip.FullAddress{
		NIC:  nicID,
		Addr: localIP,
		Port: localPort,
	}
	return gonet.DialTCPWithBind(ctx, v.stack, localFA, fa, pn)
}

// ListenTCP listens on an inner TCP port (e.g., IMS SIP sec-agree server port_s) inside this SIM's tunnel.
func (v *VirtualNIC) ListenTCP(port uint16, ipv6Mode bool) (net.Listener, error) {
	if v.isClosed() {
		return nil, ErrClosed
	}
	fa, pn := v.localBindAddr(port, ipv6Mode)
	return gonet.ListenTCP(v.stack, fa, pn)
}

// ListenUDP binds an inner UDP socket (e.g., for SIP UDP or RTP/AMR voice media) inside this SIM's tunnel.
func (v *VirtualNIC) ListenUDP(port uint16, ipv6Mode bool) (*gonet.UDPConn, error) {
	if v.isClosed() {
		return nil, ErrClosed
	}
	fa, pn := v.localBindAddr(port, ipv6Mode)
	return gonet.DialUDP(v.stack, &fa, nil, pn)
}

// DialUDP creates a connected inner UDP socket toward remote inside this SIM's tunnel.
func (v *VirtualNIC) DialUDP(localPort uint16, remote netip.AddrPort) (*gonet.UDPConn, error) {
	if v.isClosed() {
		return nil, ErrClosed
	}
	rfa, pn := toFullAddr(remote)
	var lfa *tcpip.FullAddress
	if localPort > 0 {
		tmp, _ := v.localBindAddr(localPort, remote.Addr().Is6())
		lfa = &tmp
	}
	return gonet.DialUDP(v.stack, lfa, &rfa, pn)
}

func (v *VirtualNIC) IPv4() netip.Addr { return v.ip4 }
func (v *VirtualNIC) IPv6() netip.Addr { return v.ip6 }

func (v *VirtualNIC) Close() error {
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return nil
	}
	v.closed = true
	close(v.stopCh)
	v.mu.Unlock()

	v.ep.Close()
	v.stack.Close()
	return nil
}

func (v *VirtualNIC) localBindAddr(port uint16, v6 bool) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	if v6 && v.ip6.IsValid() {
		return tcpip.FullAddress{
			NIC:  nicID,
			Addr: v.ip6,
			Port: port,
		}, ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  nicID,
		Addr: v.ip4,
		Port: port,
	}, ipv4.ProtocolNumber
}

func toFullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	if ap.Addr().Is6() {
		return tcpip.FullAddress{
			NIC:  nicID,
			Addr: ap.Addr(),
			Port: ap.Port(),
		}, ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  nicID,
		Addr: ap.Addr(),
		Port: ap.Port(),
	}, ipv4.ProtocolNumber
}
