// Package loopback chooses the address for the short-lived loopback servers
// this tool starts: OAuth callbacks and the console cookie capture.
package loopback

import (
	"fmt"
	"net"
	"runtime"
)

// FixedPort is the historical callback port. It is still what non-macOS hosts
// bind, and it is the only port Kite Connect's registered redirect URI allows.
const FixedPort = 9901

// ListenAddr returns the address a callback server should bind. On macOS the
// port is left at 0 so the kernel picks a free one: an ssh LocalForward tunnel
// or a leftover capture holds 9901 often enough that a fixed port fails the
// whole auth run there. Everywhere else the fixed port is kept so behaviour is
// unchanged. A caller that needs the port must read it back off the listener
// with Port, then rebuild its redirect URL with CallbackURL.
func ListenAddr() string {
	if runtime.GOOS == "darwin" {
		return "127.0.0.1:0"
	}
	return fmt.Sprintf("127.0.0.1:%d", FixedPort)
}

// Port returns the TCP port a listener is actually bound to. It errors rather
// than guessing when the listener is not a TCP listener.
func Port(ln net.Listener) (int, error) {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("listener address %q is not a TCP address", ln.Addr())
	}
	return addr.Port, nil
}

// CallbackURL is the OAuth redirect URI for a callback server on the given
// port. It has to stay in step with the port that was actually bound: Google
// ignores the port on loopback redirects, so any port works as long as the
// auth URL and the listener agree.
func CallbackURL(port int) string {
	return fmt.Sprintf("http://localhost:%d/callback", port)
}
