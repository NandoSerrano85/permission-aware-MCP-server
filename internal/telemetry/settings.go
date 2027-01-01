package telemetry

// The standard OTEL_* variables that sending spans depends on. They are read here and not
// by the library, which goes on with something else when it cannot use one: its default
// address, the system's trust store, no credentials. Here that stops the server, in words
// that name the variable and never what it holds.

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	sdk "go.opentelemetry.io/otel/sdk/trace"
)

const defaultCollector = "http://localhost:4318"

// The most a time may be, in milliseconds, and the most spans that may wait to be sent.
const (
	longestTime  = 60 * 60 * 1000
	longestQueue = 1_000_000
)

// settings reads the environment.
type settings func(string) string

// either is a setting of the exporter: the one for traces if it is set, or else the one for
// every signal. name is the variable that it came from.
func (get settings) either(traces, every string) (name, value string) {
	if value = strings.TrimSpace(get(traces)); value != "" {
		return traces, value
	}
	return every, strings.TrimSpace(get(every))
}

// whole is a number from 1 to most, or usual when the variable is not set.
func whole(name, value string, usual, most int) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return usual, nil
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 || number > most {
		return 0, ConfigError(name + " must be a whole number from 1 to " + strconv.Itoa(most))
	}
	return number, nil
}

// endpoint is where spans are sent: the address for traces as it is, or the one for every
// signal with the path for traces after it.
func (get settings) endpoint() (string, error) {
	name, given := get.either("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT")
	if given == "" {
		given = defaultCollector
	}
	address, err := url.Parse(given)
	if err != nil || (address.Scheme != "http" && address.Scheme != "https") || address.Hostname() == "" ||
		address.User != nil || strings.ContainsAny(given, "?#") {
		return "", ConfigError(name + " must be an http or https address, with no user name and no query; " +
			"credentials go in OTEL_EXPORTER_OTLP_HEADERS")
	}
	if name == "OTEL_EXPORTER_OTLP_ENDPOINT" {
		given = strings.TrimSuffix(given, "/") + "/v1/traces"
	}
	return given, nil
}

// headers are sent with every request: name=value, with commas between them and the
// values percent-encoded. They are where a collector's credentials are.
func (get settings) headers() (http.Header, error) {
	name, given := get.either("OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS")
	headers := http.Header{}
	for _, one := range strings.Split(given, ",") {
		if one = strings.TrimSpace(one); one == "" {
			continue
		}
		key, value, found := strings.Cut(one, "=")
		key = strings.TrimSpace(key)
		value, err := url.PathUnescape(strings.TrimSpace(value))
		if !found || err != nil || !isToken(key) || strings.ContainsFunc(value, isControl) {
			return nil, ConfigError(name + " must be name=value, with commas between more than one and values percent-encoded")
		}
		headers.Set(key, value)
	}
	return headers, nil
}

// isToken reports whether a header may have this name.
func isToken(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return r <= ' ' || r > '~' || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r)
	})
}

func isControl(r rune) bool { return r < ' ' || r == 0x7f }

// trust is how a collector over https is known, and how this server is known to it.
func (get settings) trust() (*tls.Config, error) {
	made := &tls.Config{MinVersion: tls.VersionTLS12}
	if name, file := get.either("OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", "OTEL_EXPORTER_OTLP_CERTIFICATE"); file != "" {
		content, err := os.ReadFile(file)
		made.RootCAs = x509.NewCertPool()
		if err != nil || !made.RootCAs.AppendCertsFromPEM(content) {
			return nil, ConfigError(name + " must name a file of certificates in PEM that this server can read")
		}
	}
	name, certificate := get.either("OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE")
	keyName, key := get.either("OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY", "OTEL_EXPORTER_OTLP_CLIENT_KEY")
	if certificate == "" && key == "" {
		return made, nil
	}
	pair, err := tls.LoadX509KeyPair(certificate, key)
	if err != nil {
		return nil, ConfigError(name + " and " + keyName + " must name a certificate and its key, in PEM, that this server can read")
	}
	made.Certificates = []tls.Certificate{pair}
	return made, nil
}

// collector is the one that the settings describe.
func (get settings) collector() (*collector, error) {
	address, err := get.endpoint()
	if err != nil {
		return nil, err
	}
	headers, err := get.headers()
	if err != nil {
		return nil, err
	}
	trusted, err := get.trust()
	if err != nil {
		return nil, err
	}
	name, given := get.either("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "OTEL_EXPORTER_OTLP_TIMEOUT")
	within, err := whole(name, given, 10_000, longestTime)
	if err != nil {
		return nil, err
	}
	name, compression := get.either("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "OTEL_EXPORTER_OTLP_COMPRESSION")
	if compression != "" && compression != "none" && compression != "gzip" {
		return nil, ConfigError(name + " must be gzip or none")
	}
	return newCollector(address, headers, compression == "gzip", trusted, time.Duration(within)*time.Millisecond), nil
}

// batches is how spans wait to be sent and how many go at once.
type batches struct {
	every, within time.Duration
	room, most    int
}

func (get settings) batches() (made batches, err error) {
	read := func(name string, usual, most int) (number int) {
		if err == nil {
			number, err = whole(name, get(name), usual, most)
		}
		return number
	}
	made.every = time.Duration(read("OTEL_BSP_SCHEDULE_DELAY", 5000, longestTime)) * time.Millisecond
	made.within = time.Duration(read("OTEL_BSP_EXPORT_TIMEOUT", 30_000, longestTime)) * time.Millisecond
	made.room = read("OTEL_BSP_MAX_QUEUE_SIZE", 2048, longestQueue)
	made.most = read("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", min(512, made.room), longestQueue)
	if err == nil && made.most > made.room {
		err = ConfigError("OTEL_BSP_MAX_EXPORT_BATCH_SIZE must not be more than OTEL_BSP_MAX_QUEUE_SIZE")
	}
	return made, err
}

// sampler is which traces are recorded: every one, unless the operator says otherwise. A
// traceparent can say that its caller does not record the trace. That is followed only when
// the operator has chosen a sampler that asks its parent: a caller does not decide what this
// server records.
func (get settings) sampler() (sdk.Sampler, error) {
	const name, argument = "OTEL_TRACES_SAMPLER", "OTEL_TRACES_SAMPLER_ARG"
	given := strings.ToLower(strings.TrimSpace(get(name)))
	kind, asksParent := strings.CutPrefix(given, "parentbased_")
	var made sdk.Sampler
	switch {
	case given == "", kind == "always_on":
		made = sdk.AlwaysSample()
	case kind == "always_off":
		made = sdk.NeverSample()
	case kind == "traceidratio":
		ratio := 1.0
		if part := strings.TrimSpace(get(argument)); part != "" {
			var err error
			if ratio, err = strconv.ParseFloat(part, 64); err != nil || !(ratio >= 0 && ratio <= 1) {
				return nil, ConfigError(argument + " must be a number from 0 to 1")
			}
		}
		made = sdk.TraceIDRatioBased(ratio)
	default:
		return nil, ConfigError(name + " must be one of: always_on, always_off, traceidratio, " +
			"parentbased_always_on, parentbased_always_off, parentbased_traceidratio")
	}
	if asksParent {
		made = sdk.ParentBased(made)
	}
	return made, nil
}
