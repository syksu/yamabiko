// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"syscall"
)

// The wire and the tunnel.
//
// With the adapter up, the host's traffic is routed into the tunnel, and the
// packets the tunnel itself sends to its server must not be: a session whose
// wire rides inside the tunnel rides on another session, or on itself. The
// split routes hold a route for every server by the physical gateway
// (netcfg.SetupSplitRoutes). wireOutside checks the result before a move.

// wireControl is nil on Linux: the split routes keep the server outside the
// tunnel, so no socket needs binding to an interface.
func wireControl(string) func(network, address string, c syscall.RawConn) error {
	return nil
}

// probeControl is wireControl in a run that has the adapter, and nil in one
// that has none. The checks of exits and nodes (GET /nodes) open their
// sockets through it, as the client opens its own: a check then measures the
// way to a node, not the way through the tunnel and on to it.
var probeControl func(network, address string, c syscall.RawConn) error

// wireOutside reports an error if a socket opened to server as the client
// opens its own would leave by an address of the adapter tunName: the wire
// would then ride in the tunnel. No packet is sent.
func wireOutside(control func(network, address string, c syscall.RawConn) error, server *net.UDPAddr, tunName string) error {
	d := net.Dialer{Control: control}
	c, err := d.Dial("udp", server.String())
	if err != nil {
		return nil // nothing learnt; the handshake will say what is wrong
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	local, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return nil
	}
	if onInterface(tunName, local.Unmap().WithZone("")) {
		return fmt.Errorf("the way to %v leads into the tunnel itself (a socket to it leaves from %v, an address of %s): the route that keeps it outside is not in effect", server, local.Unmap(), tunName)
	}
	return nil
}

// onInterface reports whether a is one of the addresses of the interface name.
func onInterface(name string, a netip.Addr) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, _ := ifc.Addrs()
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// logWirePath says, once the split routes are up, which way a new socket to
// server would go.
func logWirePath(control func(network, address string, c syscall.RawConn) error, server *net.UDPAddr, tun string) {
	if err := wireOutside(control, server, tun); err != nil {
		log.Printf("yamabiko: WARNING: %v; a reconnect or a move would not get out", err)
	}
}
