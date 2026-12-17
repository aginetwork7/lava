package middleware_accesslog

import (
	"fmt"
	"regexp"
	"strings"
)

// Config controls what the access log redacts before writing a record.
type Config struct {
	// RedactURIPatterns are regular expressions applied to the request URI fields
	// (service, endpoint, query, referer). If a pattern has a capture group, the
	// first group is kept and the rest of the match is replaced with "***";
	// otherwise the whole match is replaced.
	// Example: '(/push_nmea/)[^/?]+' logs "/push_nmea/***".
	RedactURIPatterns []string `yaml:"redact_uri_patterns"`

	// RedactHeaders are extra header names whose values are masked when headers
	// are dumped (X-Log-Option: all). defaultRedactHeaders are always masked.
	RedactHeaders []string `yaml:"redact_headers"`
}

const redactedValue = "***"

var defaultRedactHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
}

type uriRule struct {
	re   *regexp.Regexp
	repl string
}

type redactor struct {
	uriRules  []uriRule
	sensitive map[string]struct{}
}

func newRedactor(cfg *Config) *redactor {
	r := &redactor{sensitive: make(map[string]struct{})}
	for _, h := range defaultRedactHeaders {
		r.sensitive[strings.ToLower(h)] = struct{}{}
	}
	if cfg == nil {
		return r
	}

	for _, h := range cfg.RedactHeaders {
		if h = strings.TrimSpace(h); h != "" {
			r.sensitive[strings.ToLower(h)] = struct{}{}
		}
	}

	for _, p := range cfg.RedactURIPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			panic(fmt.Errorf("accesslog: invalid redact_uri_patterns entry %q: %w", p, err))
		}
		repl := redactedValue
		if re.NumSubexp() > 0 {
			repl = "${1}" + redactedValue
		}
		r.uriRules = append(r.uriRules, uriRule{re: re, repl: repl})
	}
	return r
}

func (r *redactor) uri(s string) string {
	if s == "" {
		return s
	}
	for _, rule := range r.uriRules {
		s = rule.re.ReplaceAllString(s, rule.repl)
	}
	return s
}

func (r *redactor) sensitiveHeader(key string) bool {
	_, ok := r.sensitive[strings.ToLower(key)]
	return ok
}

// headerVisitor is implemented by both fasthttp request and response headers.
type headerVisitor interface {
	VisitAll(f func(key, value []byte))
}

// headers renders all headers as "Key: value" lines with sensitive values masked.
func (r *redactor) headers(h headerVisitor) string {
	var b strings.Builder
	h.VisitAll(func(key, value []byte) {
		b.Write(key)
		b.WriteString(": ")
		if r.sensitiveHeader(string(key)) {
			b.WriteString(redactedValue)
		} else {
			b.Write(value)
		}
		b.WriteString("\r\n")
	})
	return b.String()
}
