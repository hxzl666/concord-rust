// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Concord: what tsnet needs of this package when netstack is left out. Nothing is intercepted and
// nothing can be dialed or listened on; tsnet.Server.TailnetDial makes the node's own dials.
//
//go:build ts_omit_netstack

package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/metacubex/tailscale/net/dns"
	"github.com/metacubex/tailscale/net/tsdial"
	"github.com/metacubex/tailscale/net/tstun"
	"github.com/metacubex/tailscale/proxymap"
	"github.com/metacubex/tailscale/types/logger"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/types/nettype"
	"github.com/metacubex/tailscale/types/views"
	"github.com/metacubex/tailscale/wgengine"
	"github.com/metacubex/tailscale/wgengine/magicsock"
)

var errOmitted = errors.New("netstack is left out of this build")

type Impl struct {
	ProcessLocalIPs              bool
	ProcessSubnets               bool
	CheckLocalTransportEndpoints bool
	GetTCPHandlerForFlow         func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool)
	GetUDPHandlerForFlow         func(src, dst netip.AddrPort) (handler func(nettype.ConnPacketConn), intercept bool)
}

func Create(logger.Logf, *tstun.Wrapper, wgengine.Engine, *magicsock.Conn, *tsdial.Dialer, *dns.Manager, *proxymap.Mapper) (*Impl, error) {
	return &Impl{}, nil
}

func (*Impl) Start(any) error                                  { return nil }
func (*Impl) Close() error                                     { return nil }
func (*Impl) UpdateNetstackIPs(*netmap.NetworkMap)             {}
func (*Impl) UpdateIPServiceMappings(netmap.IPServiceMappings) {}
func (*Impl) UpdateActiveVIPServices(views.Slice[string])      {}

func (*Impl) DialContextTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, errOmitted
}

func (*Impl) DialContextUDP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, errOmitted
}

func (*Impl) DialContextTCPWithBind(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error) {
	return nil, errOmitted
}

func (*Impl) DialContextUDPWithBind(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error) {
	return nil, errOmitted
}

func (*Impl) ListenPacket(string, string) (net.PacketConn, error) { return nil, errOmitted }
func (*Impl) ListenTCP(string, string) (net.Listener, error)      { return nil, errOmitted }
