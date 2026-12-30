// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package yamabiko

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/syksu/tsubasa/conf"
	"github.com/syksu/tsubasa/metrics"
	"github.com/syksu/tsubasa/netcfg"
	"github.com/syksu/tsubasa/netstack"
	"github.com/syksu/tsubasa/relay"
	"github.com/syksu/yamabiko/internal/tproxy"
)

// runTPROXYMode runs yamabiko as a transparent gateway for the configured LAN
// clients without an adapter of its own. TCP and UDP arriving at this machine
// are handed over by netfilter's TPROXY target; each flow keeps its original
// destination and is carried through tsubasa streams (or the originator
// netstack when a stream is unavailable). Port 53 from the LAN is sent to the
// first configured resolver through the same path.
func runTPROXYMode(parent context.Context, doc *conf.Doc, cfg relay.Config, addrs []*net.UDPAddr, listen string) error {
	if len(addrs) == 0 {
		return errors.New("tproxy mode needs exits/server (nodes are not supported in tproxy mode yet)")
	}
	listen, err := normalizeTProxyListen(listen)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()

	localPfx, local6 := tunAddrs(doc)
	if !localPfx.IsValid() {
		return errors.New("tproxy: tun-addr gives no usable IPv4 address")
	}
	tunSubnet := localPfx.Masked()
	given, err := prefixList(doc, "tproxy.lan")
	if err != nil {
		return err
	}
	_, wan := physicalInterface()
	lanStrings := netcfg.LANGatewayNets(given, tunSubnet, wan)
	lans := make([]netip.Prefix, 0, len(lanStrings))
	for _, raw := range lanStrings {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		lans = append(lans, p)
	}
	if len(lans) == 0 {
		return errors.New("tproxy: no IPv4 LAN to intercept (set [tproxy] lan or run on a private LAN)")
	}
	dnsAddr := netip.MustParseAddr("1.1.1.1")
	servers, err := dnsServers(doc)
	if err != nil {
		return err
	}
	if len(servers) > 0 {
		dnsAddr = servers[0]
	}

	resolver, err := proxyResolver(doc)
	if err != nil {
		return err
	}
	mtu := uint32(tunMTU(doc))
	q := make(chan []byte, 512)
	ns, err := netstack.NewOriginator(mtu, localPfx.Addr(), resolver, func(p []byte) error {
		select {
		case q <- append([]byte(nil), p...):
		default:
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer ns.Close()
	if local6.IsValid() {
		if err := ns.AddAddress(local6.Addr()); err != nil {
			return err
		}
	}
	go ns.Run(ctx)
	app := &originatorApp{ns: ns, q: q, wake: make(chan struct{}, 1)}

	tp, err := parseYamabikoTransport(doc.Str("transport", "udp"))
	if err != nil {
		return err
	}
	cfg.Transport = relayTransportForYamabiko(tp)
	client := relay.NewPacketClient(app, addrs, cfg, doc.Dur("keepalive", defaultKeepalive))
	if err := client.Start(ctx); err != nil {
		return err
	}
	defer func() {
		stop()
		waitWires(client)
	}()

	dialer := streamDialer{fallback: ns}
	if doc.Bool("streams.udp", false) {
		dialer.udp = client
	}
	if doc.Bool("streams.tcp", true) {
		dialer.streams = client
		if client.StreamsAvailable() {
			log.Printf("yamabiko: the exit takes streams: TPROXY TCP/UDP flows end here and the exit opens the destination")
		}
	}
	if strings.TrimSpace(doc.Str("control", "")) != "" {
		log.Printf("yamabiko: control plane is not available in tproxy mode")
	}
	if addr := strings.TrimSpace(doc.Str("metrics", "")); addr != "" {
		stopMetrics, err := metrics.Serve(addr, client.Stats, client.Hops)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		defer stopMetrics()
		log.Printf("yamabiko: metrics at http://%s/", addr)
	}

	srv, err := tproxy.New(tproxy.Options{
		Listen:  listen,
		LAN:     lans,
		Exclude: []netip.Prefix{tunSubnet},
		DNS:     dnsAddr,
		Dialer:  dialer,
		Logf:    func(format string, args ...any) { log.Printf("yamabiko: tproxy: "+format, args...) },
	})
	if err != nil {
		return err
	}
	return srv.Run(ctx)
}
