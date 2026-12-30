// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"strings"
	"testing"

	"github.com/syksu/tsubasa/conf"
)

const tproxyTestBase = "password = \"p\"\nexits = [\"a=192.0.2.1:15300\"]\n"

func tproxyTestDoc(t *testing.T, s string) *conf.Doc {
	t.Helper()
	d, err := conf.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTProxyModeValidation(t *testing.T) {
	cases := []struct {
		name     string
		toml     string
		wantErr  string
		wantAddr string
	}{
		{
			name:     "explicit mode",
			toml:     tproxyTestBase + "mode = \"tproxy\"\n[tproxy]\nlisten = \"0.0.0.0:7891\"\nlan = [\"10.0.0.0/24\"]\n",
			wantAddr: "0.0.0.0:7891",
		},
		{
			name:     "inferred from listener",
			toml:     tproxyTestBase + "[tproxy]\nlisten = \":7891\"\n",
			wantAddr: ":7891",
		},
		{
			name:    "missing listen",
			toml:    tproxyTestBase + "mode = \"tproxy\"\n",
			wantErr: "tproxy.listen",
		},
		{
			name:    "loopback listen",
			toml:    tproxyTestBase + "mode = \"tproxy\"\n[tproxy]\nlisten = \"127.0.0.1:7891\"\n",
			wantErr: "0.0.0.0",
		},
		{
			name:    "IPv6 LAN",
			toml:    tproxyTestBase + "mode = \"tproxy\"\n[tproxy]\nlisten = \"0.0.0.0:7891\"\nlan = [\"fd00::/8\"]\n",
			wantErr: "IPv4",
		},
		{
			name:    "ambiguous listeners",
			toml:    tproxyTestBase + "socks-listen = \"127.0.0.1:1080\"\n[tproxy]\nlisten = \"0.0.0.0:7891\"\n",
			wantErr: "both socks-listen and tproxy.listen",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := tproxyTestDoc(t, c.toml)
			err := validateYamabikoDoc(d)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("validate error = %v, want containing %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := tproxyListen(d); got != c.wantAddr {
				t.Fatalf("tproxyListen = %q, want %q", got, c.wantAddr)
			}
			if got := proxyListen(d); got != "" {
				t.Fatalf("proxyListen = %q in tproxy mode", got)
			}
		})
	}
}

func TestTProxyConfigFieldsRoundTrip(t *testing.T) {
	d := tproxyTestDoc(t, tproxyTestBase+"mode = \"tproxy\"\ntun-addr = \"10.9.0.2/24\"\n[tproxy]\nlisten = \"0.0.0.0:7891\"\nlan = [\"10.0.0.0/24\", \"10.0.1.0/24\"]\n")
	if err := validateYamabikoDoc(d); err != nil {
		t.Fatal(err)
	}
	again := tproxyTestDoc(t, composeTOML(fieldsFromDoc(d), "p"))
	if err := validateYamabikoDoc(again); err != nil {
		t.Fatalf("composed config invalid: %v\n%s", err, composeTOML(fieldsFromDoc(d), "p"))
	}
	if got := again.Str("tproxy.listen", ""); got != "0.0.0.0:7891" {
		t.Fatalf("tproxy.listen = %q after round trip", got)
	}
	if got := strings.Join(again.Strs("tproxy.lan"), ","); got != "10.0.0.0/24,10.0.1.0/24" {
		t.Fatalf("tproxy.lan = %q after round trip", got)
	}
	if got := again.Str("mode", ""); got != "tproxy" {
		t.Fatalf("mode = %q after round trip", got)
	}
}

func TestNormalizeTProxyListen(t *testing.T) {
	for _, c := range []struct {
		in, want, err string
	}{
		{"0.0.0.0:7891", "0.0.0.0:7891", ""},
		{":7891", "0.0.0.0:7891", ""},
		{"127.0.0.1:7891", "", "0.0.0.0"},
		{"0.0.0.0:0", "", "bad port"},
		{"0.0.0.0", "", "host:port"},
	} {
		got, err := normalizeTProxyListen(c.in)
		if c.err == "" && (err != nil || got != c.want) {
			t.Fatalf("normalizeTProxyListen(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
		if c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Fatalf("normalizeTProxyListen(%q) error = %v, want containing %q", c.in, err, c.err)
		}
	}
}
