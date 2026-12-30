// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/syksu/tsubasa/conf"
)

// tproxyListen is the TPROXY listener address when this run is the TPROXY
// mode. As with proxyListen, an address without a mode selects the mode; both
// addresses present without a mode is rejected by validateYamabikoDoc.
func tproxyListen(d *conf.Doc) string {
	mode := strings.TrimSpace(d.Str("mode", ""))
	switch mode {
	case "adapter", "proxy":
		return ""
	case "":
		if strings.TrimSpace(d.Str("socks-listen", "")) != "" {
			return ""
		}
	case "tproxy":
	default:
		return ""
	}
	return strings.TrimSpace(d.Str("tproxy.listen", ""))
}

// normalizeTProxyListen requires the wildcard IPv4 address TPROXY uses and
// returns it as 0.0.0.0:port.
func normalizeTProxyListen(raw string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("must be host:port")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return "", fmt.Errorf("bad port %q", port)
	}
	if host != "" && host != "0.0.0.0" {
		return "", fmt.Errorf("must listen on 0.0.0.0:port (got host %q)", host)
	}
	return net.JoinHostPort("0.0.0.0", strconv.Itoa(pn)), nil
}
