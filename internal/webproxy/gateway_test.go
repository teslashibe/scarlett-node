package webproxy

import "testing"

func TestOnlyKnownGatewaysResolveRemotely(t *testing.T) {
	for host, want := range map[string]string{"gate.decodo.com": Decodo, "GATE.Decodo.com.": Decodo, "P.WEBSHARE.IO": Webshare, "p.webshare.io.spoof.example": "", "foo.decodo.com": "", "gate.decodo.com..": "", "127.0.0.1": "", "": ""} {
		if got := Gateway(host); got != want {
			t.Fatalf("gateway(%q)=%q", host, got)
		}
	}
}
