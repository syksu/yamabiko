// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package tproxy

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"github.com/syksu/tsubasa/netcfg"
)

const (
	chainParent   = "YAMABIKO-TPROXY"
	chainLAN      = "YAMABIKO-TPROXY-IN"
	rulePref      = "233"
	ruleTable     = "233"
	proxyMark     = "0x233"
	proxyMarkMask = "0x233/0xffffffff"
)

// setupRules installs the mangle chains and policy route that deliver LAN
// traffic to this process's transparent sockets. Everything it adds is removed
// by the returned function.
func setupRules(lans, exclude []netip.Prefix, port int) (func(), error) {
	cleanupRules()
	portText := strconv.Itoa(port)
	if err := netcfg.IPRun("-4", "rule", "add", "pref", rulePref, "fwmark", proxyMark, "lookup", ruleTable); err != nil {
		return nil, fmt.Errorf("tproxy: policy rule: %w", err)
	}
	if err := netcfg.IPRun("-4", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", ruleTable); err != nil {
		cleanupRules()
		return nil, fmt.Errorf("tproxy: local route: %w", err)
	}
	if err := iptRun("-t", "mangle", "-N", chainParent); err != nil {
		cleanupRules()
		return nil, fmt.Errorf("tproxy: iptables chain: %w", err)
	}
	if err := iptRun("-t", "mangle", "-N", chainLAN); err != nil {
		cleanupRules()
		return nil, fmt.Errorf("tproxy: iptables chain: %w", err)
	}
	fail := func(err error) (func(), error) {
		cleanupRules()
		return nil, fmt.Errorf("tproxy: iptables: %w", err)
	}
	for _, p := range lans {
		if err := iptRun("-t", "mangle", "-A", chainParent, "-s", p.String(), "-j", chainLAN); err != nil {
			return fail(err)
		}
	}
	for _, proto := range []string{"udp", "tcp"} {
		if err := iptRun("-t", "mangle", "-A", chainLAN, "-p", proto, "-m", proto, "--dport", "53", "-j", "TPROXY", "--on-port", portText, "--tproxy-mark", proxyMarkMask); err != nil {
			return fail(err)
		}
	}
	for _, p := range exclude {
		if err := iptRun("-t", "mangle", "-A", chainLAN, "-d", p.String(), "-j", "RETURN"); err != nil {
			return fail(err)
		}
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := iptRun("-t", "mangle", "-A", chainLAN, "-p", proto, "-j", "TPROXY", "--on-port", portText, "--tproxy-mark", proxyMarkMask); err != nil {
			return fail(err)
		}
	}
	if err := iptRun("-t", "mangle", "-I", "PREROUTING", "1", "-j", chainParent); err != nil {
		return fail(err)
	}
	return cleanupRules, nil
}

// cleanupRules removes this package's netfilter chains, policy rule and local
// route, ignoring absent pieces. It is used both at startup (to clean a stale
// run) and on shutdown.
func cleanupRules() {
	for i := 0; i < 64; i++ {
		if err := iptRun("-t", "mangle", "-D", "PREROUTING", "-j", chainParent); err != nil {
			break
		}
	}
	_ = iptRun("-t", "mangle", "-F", chainParent)
	_ = iptRun("-t", "mangle", "-F", chainLAN)
	_ = iptRun("-t", "mangle", "-X", chainLAN)
	_ = iptRun("-t", "mangle", "-X", chainParent)
	for i := 0; i < 64; i++ {
		if err := netcfg.IPRun("-4", "rule", "del", "fwmark", proxyMark, "lookup", ruleTable); err != nil {
			break
		}
	}
	_ = netcfg.IPRun("-4", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", ruleTable)
}

// iptRun invokes iptables with a lock wait and reports its stderr on failure.
// The upstream tsubasa netcfg package no longer exports an iptables runner; the
// TPROXY rules are IPv4-only and stay in iptables.
func iptRun(args ...string) error {
	out, err := exec.Command("iptables", append([]string{"-w"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
