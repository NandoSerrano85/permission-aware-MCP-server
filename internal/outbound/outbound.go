// Package outbound is what every HTTP client of this server needs to know: which hosts are
// this machine, when a proxy is used, and how long an answer asks to be left alone. It knows
// of no system that is called.
package outbound

import (
	"cmp"
	"errors"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/net/http/httpproxy"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// ThisMachine reports whether host is this machine: a loopback address, or the name
// localhost, which a Dialer connects to at a loopback address or not at all.
func ThisMachine(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// Proxy is the environment's, but for this machine, which plain http may be spoken to:
// net/http makes that exception for localhost in small letters only. ALL_PROXY counts where
// the variable of the address's own scheme is not set, as it did in the Python server, and
// net/http does not know it.
func Proxy(request *http.Request) (*url.URL, error) {
	if ThisMachine(request.URL.Hostname()) {
		return nil, nil
	}
	return environment()(request.URL)
}

// environment is read once, as net/http does.
var environment = sync.OnceValue(func() func(*url.URL) (*url.URL, error) {
	named := httpproxy.FromEnvironment()
	all := cmp.Or(os.Getenv("all_proxy"), os.Getenv("ALL_PROXY"))
	named.HTTPProxy, named.HTTPSProxy = cmp.Or(named.HTTPProxy, all), cmp.Or(named.HTTPSProxy, all)
	return named.ProxyFunc()
})

// Dialer connects to address, and tries for no longer than within.
func Dialer(address string, within time.Duration) *net.Dialer {
	made := &net.Dialer{Timeout: within, KeepAlive: 30 * time.Second}
	if host, _, err := net.SplitHostPort(address); err == nil && ThisMachine(host) {
		made.Control = onlyHere
	}
	return made
}

// onlyHere refuses to connect to an address, as resolved, that is not this machine's.
func onlyHere(_, resolved string, _ syscall.RawConn) error {
	if to, err := netip.ParseAddrPort(resolved); err != nil || !to.Addr().IsLoopback() {
		return errors.New("this machine's name leads to another")
	}
	return nil
}

// Dialled reports whether a connection was never made. The dial can be inside another
// operation: a proxy named in the environment that is not there fails as "proxyconnect".
func Dialled(err error) bool {
	var operation *net.OpError
	for errors.As(err, &operation) {
		if operation.Op == "dial" {
			return true
		}
		err = operation.Err
	}
	return false
}

// A number as Python's float() reads one, which is how the Python server reads the header:
// digits may have single underscores between them, and inf, infinity and nan are numbers.
var pythonFloat = regexp.MustCompile(`^[+-]?(?:(?:\d+(?:_\d+)*\.?(?:\d+(?:_\d+)*)?|\.\d+(?:_\d+)*)` +
	`(?:[eE][+-]?\d+(?:_\d+)*)?|(?i:inf|infinity|nan))$`)

// Float is Python's float() of text, and whether the text is a number there.
func Float(text string) (float64, bool) {
	text = strings.Map(asciiDigit, domain.Strip(text))
	if !pythonFloat.MatchString(text) {
		return 0, false
	}
	if strings.HasSuffix(strings.ToLower(text), "nan") {
		return math.NaN(), true
	}
	// Too large to write down is an infinity: the error is not one.
	value, _ := strconv.ParseFloat(strings.ReplaceAll(text, "_", ""), 64)
	return value, true
}

// RetryAfter is how many seconds a Retry-After header asks for, never below zero, and
// whether it says: it holds a number of seconds or a date.
func RetryAfter(value string, now float64) (seconds float64, said bool) {
	text := strings.Map(asciiDigit, domain.Strip(value))
	seconds, said = Float(text)
	if !said {
		when, err := date(text)
		if err != nil {
			return 0, false
		}
		seconds = float64(when.UnixMicro())/1e6 - now
	}
	if math.IsNaN(seconds) {
		return 0, false
	}
	return math.Max(seconds, 0), true
}

// asciiDigit is a decimal digit of any script as the digit 0 to 9 it stands for. Unicode
// keeps each script's ten in a row, in order.
func asciiDigit(r rune) rune {
	if r < 0x80 || !unicode.Is(unicode.Nd, r) {
		return r
	}
	first := r
	for unicode.Is(unicode.Nd, first-1) {
		first--
	}
	return '0' + (r-first)%10
}

// date reads a date as HTTP writes one, or as mail does.
func date(text string) (time.Time, error) {
	if when, err := http.ParseTime(text); err == nil {
		return when, nil
	}
	return mail.ParseDate(text)
}
