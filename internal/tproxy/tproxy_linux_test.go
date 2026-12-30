// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package tproxy

import (
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestOriginalDstFromOOB(t *testing.T) {
	b := make([]byte, unix.CmsgSpace(unix.SizeofSockaddrInet4))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = unix.SOL_IP
	h.Type = unix.IP_ORIGDSTADDR
	h.SetLen(unix.CmsgLen(unix.SizeofSockaddrInet4))

	// sockaddr_in: family, port in network byte order, address.
	raw := b[unix.CmsgLen(0):]
	raw[0] = unix.AF_INET
	raw[1] = 0
	raw[2] = 0
	raw[3] = 53
	raw[4], raw[5], raw[6], raw[7] = 10, 0, 0, 99

	got, ok := originalDstFromOOB(b)
	if !ok {
		t.Fatal("originalDstFromOOB returned no destination")
	}
	want := netip.MustParseAddrPort("10.0.0.99:53")
	if got != want {
		t.Fatalf("originalDstFromOOB = %v, want %v", got, want)
	}
}
