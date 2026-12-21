//go:build ctstest

package main

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/metacubex/tailscale/net/packet"
	"github.com/metacubex/tailscale/net/tstun"
	"github.com/metacubex/tailscale/types/ipproto"
	"github.com/metacubex/tailscale/util/eventbus"
	"github.com/metacubex/tailscale/util/usermetric"
)

func TestARawPacketTheNodeInjectsReachesWireGuardWithoutNetstack(t *testing.T) {
	self4, peer4 := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	self6, peer6 := netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fd7a:115c:a1e0::2")
	cases := map[string][]byte{
		"TSMP reject of an IPv4 SYN": packet.Generate(packet.TailscaleRejectedHeader{
			IPSrc:  self4,
			IPDst:  peer4,
			Src:    netip.AddrPortFrom(peer4, 40000),
			Dst:    netip.AddrPortFrom(self4, 22),
			Proto:  ipproto.TCP,
			Reason: packet.RejectedDueToACLs,
		}, nil),
		"TSMP ping over IPv6": packet.Generate(packet.IP6Header{
			IPProto: ipproto.TSMP,
			Src:     self6,
			Dst:     peer6,
		}, []byte{byte(packet.TSMPTypePing), 1, 2, 3, 4, 5, 6, 7, 8}),
	}
	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			bus := eventbus.New()
			t.Cleanup(bus.Close)
			dev := newStubTun()
			w := tstun.Wrap(t.Logf, dev, new(usermetric.Registry), bus)
			t.Cleanup(func() { w.Close() })
			w.Start()

			want := bytes.Clone(pkt)
			if err := w.InjectOutbound(pkt); err != nil {
				t.Fatalf("InjectOutbound: %v", err)
			}
			buf := make([]byte, tstun.PacketStartOffset+tunMTU)
			sizes := make([]int, 1)
			n, err := w.Read([][]byte{buf}, sizes, tstun.PacketStartOffset)
			if err != nil || n != 1 || sizes[0] != len(want) {
				t.Fatalf("Read: n=%d, size=%d (want %d), err=%v", n, sizes[0], len(want), err)
			}
			if got := buf[tstun.PacketStartOffset : tstun.PacketStartOffset+sizes[0]]; !bytes.Equal(got, want) {
				t.Fatalf("WireGuard read % x, want % x", got, want)
			}
		})
	}
}
