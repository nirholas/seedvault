package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/mirror"
)

const testOnionURL = "http://aoqqpp7tzyil4hlq3umoos6atft6jvrqtosq2xy53sdgiesvgg4bqead.onion"

// Tor delivers onion traffic from 127.0.0.1, which --trust-proxy trusts by default. The
// onion listener must strip forwarding headers so onion clients can't forge their IP.
func TestOnionListenerIgnoresForwardedIdentity(t *testing.T) {
	cfg := apiConfig{trustProxy: true, trustedProxyCIDRs: parseCIDRs([]string{"127.0.0.0/8"}), trustCloudflare: true}
	var seen string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = clientIP(r, cfg) })

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	req.RemoteAddr = "127.0.0.1:41000"
	req.Header.Set("X-Real-IP", "203.0.113.7")
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9")
	req.Header.Set("CF-Connecting-IP", "192.0.2.55")

	// Sanity check: on the normal listener these headers are honored.
	inner.ServeHTTP(httptest.NewRecorder(), req.Clone(req.Context()))
	if seen != "203.0.113.7" {
		t.Fatalf("precondition: trusted proxy header should be honored on the main listener, got %s", seen)
	}

	onionOnlyHandler(inner).ServeHTTP(httptest.NewRecorder(), req)
	if seen != "127.0.0.1" {
		t.Fatalf("onion clients must not control their rate-limit identity, got %s", seen)
	}
}

func TestOnionURLInHealthAndMirrors(t *testing.T) {
	store, err := catalog.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := &onionState{}
	h := buildRouter(store, "", apiConfig{onion: state, upstreamHF: "https://huggingface.co"})

	getJSON := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", path, rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	mirrorURLs := func() []string {
		var urls []string
		for _, it := range getJSON("/api/v1/mirrors")["items"].([]any) {
			urls = append(urls, it.(map[string]any)["url"].(string))
		}
		return urls
	}

	state.set("", "starting")
	if got := getJSON("/healthz")["onion_status"]; got != "starting" {
		t.Fatalf("onion_status = %v", got)
	}
	for _, u := range mirrorURLs() {
		if u == testOnionURL {
			t.Fatal("an unpublished onion must not be advertised")
		}
	}

	state.set(testOnionURL, "published")
	health := getJSON("/healthz")
	if health["onion_url"] != testOnionURL || health["onion_status"] != "published" {
		t.Fatalf("healthz onion fields: %v %v", health["onion_url"], health["onion_status"])
	}
	found := false
	for _, u := range mirrorURLs() {
		found = found || u == testOnionURL
	}
	if !found {
		t.Fatal("published onion must be listed in /api/v1/mirrors")
	}

	// Gateways without the feature expose no onion fields at all.
	plain := buildRouter(store, "", apiConfig{upstreamHF: "https://huggingface.co"})
	rec := httptest.NewRecorder()
	plain.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if _, ok := body["onion_url"]; ok {
		t.Fatal("onion fields must be absent when the onion service is disabled")
	}
}

func TestWithOnionMirrorDeduplicates(t *testing.T) {
	state := &onionState{}
	state.set(testOnionURL, "published")
	list := []mirror.Mirror{{ID: "community-1", URL: testOnionURL + "/"}}
	if got := withOnionMirror(list, state); len(got) != 1 {
		t.Fatalf("an onion already listed via SEEDVAULT_EXTRA_MIRRORS must not be duplicated: %+v", got)
	}
	if got := withOnionMirror(nil, nil); len(got) != 0 {
		t.Fatal("nil state must add nothing")
	}
}
