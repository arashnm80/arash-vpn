package server

import (
	"net/http"
	"strings"
	"testing"
)

func call(t *testing.T, s *Server, method, path, token, host, body string) int {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+s.host+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("X-Token", token)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestAccessControl(t *testing.T) {
	dir := t.TempDir()
	s, err := Start(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := call(t, s, "GET", "/api/state", "", "", ""); got != 401 {
		t.Error("no token:", got)
	}
	if got := call(t, s, "GET", "/api/state", s.token, "evil.example", ""); got != 403 {
		t.Error("foreign host:", got)
	}
	if got := call(t, s, "GET", "/api/state", s.token, "", ""); got != 200 {
		t.Error("valid:", got)
	}
	if got := call(t, s, "PUT", "/api/config", s.token, "", `{"default":{"action":"nope"}}`); got != 400 {
		t.Error("bad config:", got)
	}
	if got := call(t, s, "POST", "/api/connect", s.token, "", ""); got != 409 {
		t.Error("connect without a proxy:", got)
	}
	if url, ok := Running(dir); !ok || url != s.URL() {
		t.Error("running instance not found")
	}
}
