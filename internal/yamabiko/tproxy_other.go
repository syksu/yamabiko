// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package yamabiko

import (
	"context"
	"errors"
	"net"

	"github.com/syksu/tsubasa/conf"
	"github.com/syksu/tsubasa/relay"
)

func runTPROXYMode(context.Context, *conf.Doc, relay.Config, []*net.UDPAddr, string) error {
	return errors.New("tproxy mode is Linux only")
}
