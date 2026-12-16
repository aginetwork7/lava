package middleware_accesslog

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pubgo/funk/log"
	"github.com/pubgo/lava/lava"
	"github.com/rs/zerolog"
)

const testToken = "eyJhbGciOiJIUzI1NiJ9.secret-payload.sig"

type fakeRequest struct {
	header lava.RequestHeader
	uri    string
}

func (r *fakeRequest) Client() bool                { return false }
func (r *fakeRequest) Kind() string                { return "http" }
func (r *fakeRequest) Stream() bool                { return false }
func (r *fakeRequest) Service() string             { return r.uri }
func (r *fakeRequest) Operation() string           { return "POST /agi7/api" }
func (r *fakeRequest) Endpoint() string            { return r.uri }
func (r *fakeRequest) ContentType() string         { return "application/json" }
func (r *fakeRequest) Header() *lava.RequestHeader { return &r.header }
func (r *fakeRequest) Payload() interface{}        { return nil }

func newFakeRequest(logAll bool) *fakeRequest {
	req := &fakeRequest{uri: "/agi7/api/geolocation/push_nmea/" + testToken + "?a=1"}
	req.header.SetMethod("POST")
	req.header.SetRequestURI(req.uri)
	req.header.Set("Authorization", "Bearer "+testToken)
	req.header.Set("X-Custom-Secret", "custom-"+testToken)
	req.header.Set("X-Trace", "keep-me")
	req.header.SetCookie("session", "cookie-"+testToken)
	if logAll {
		req.header.Set("X-Log-Option", "all")
	}
	return req
}

func runMiddleware(t *testing.T, cfg *Config, req lava.Request, handlerErr error) string {
	t.Helper()
	var buf bytes.Buffer
	zl := zerolog.New(&buf)
	m := NewWithConfig(log.New(&zl), cfg)
	h := m.Middleware(func(ctx context.Context, req lava.Request) (lava.Response, error) {
		return nil, handlerErr
	})
	_, _ = h(context.Background(), req)
	return buf.String()
}

func TestRedactsURIWithConfiguredPattern(t *testing.T) {
	cfg := &Config{RedactURIPatterns: []string{`(/push_nmea/)[^/?]+`}}
	out := runMiddleware(t, cfg, newFakeRequest(false), nil)

	if strings.Contains(out, testToken) {
		t.Fatalf("token leaked into access log: %s", out)
	}
	for _, field := range []string{`"service":"/agi7/api/geolocation/push_nmea/***?a=1"`, `"endpoint":"/agi7/api/geolocation/push_nmea/***?a=1"`, `"query":"/agi7/api/geolocation/push_nmea/***?a=1"`} {
		if !strings.Contains(out, field) {
			t.Fatalf("expected %s in %s", field, out)
		}
	}
}

func TestPatternWithoutGroupReplacesWholeMatch(t *testing.T) {
	r := newRedactor(&Config{RedactURIPatterns: []string{`token=[^&]+`}})
	if got := r.uri("/x?token=abc&b=2"); got != "/x?***&b=2" {
		t.Fatalf("got %q", got)
	}
}

func TestNoPatternsKeepsURI(t *testing.T) {
	out := runMiddleware(t, nil, newFakeRequest(false), nil)
	if !strings.Contains(out, `"query":"/agi7/api/geolocation/push_nmea/`+testToken+`?a=1"`) {
		t.Fatalf("URI should be unchanged without patterns: %s", out)
	}
}

func TestMasksSensitiveHeadersOnLogOptionAll(t *testing.T) {
	cfg := &Config{
		RedactURIPatterns: []string{`(/push_nmea/)[^/?]+`},
		RedactHeaders:     []string{"x-custom-secret"},
	}
	out := runMiddleware(t, cfg, newFakeRequest(true), errors.New("boom"))

	if !strings.Contains(out, "req_header") {
		t.Fatalf("expected req_header to be dumped: %s", out)
	}
	if strings.Contains(out, testToken) {
		t.Fatalf("secret leaked into access log: %s", out)
	}
	for _, want := range []string{"Authorization: ***", "Cookie: ***", "X-Custom-Secret: ***", "X-Trace: keep-me"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in %s", want, out)
		}
	}
}

func TestDefaultConfigMasksAuthorization(t *testing.T) {
	out := runMiddleware(t, nil, newFakeRequest(true), errors.New("boom"))
	if !strings.Contains(out, "Authorization: ***") {
		t.Fatalf("Authorization should be masked by default: %s", out)
	}
	if strings.Contains(out, "Bearer "+testToken) {
		t.Fatalf("Authorization leaked: %s", out)
	}
}

func TestInvalidPatternPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for invalid pattern")
		}
	}()
	newRedactor(&Config{RedactURIPatterns: []string{"("}})
}
