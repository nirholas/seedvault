package hfclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepoMetaRestricted(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"id":"a/b"}`:                  false,
		`{"id":"a/b","gated":false}`:    false,
		`{"id":"a/b","gated":"auto"}`:   true,
		`{"id":"a/b","gated":"manual"}`: true,
		`{"id":"a/b","private":true}`:   true,
		`{"id":"a/b","gated":true}`:     true,
		`{"id":"a/b","private":false}`:  false,
		`{"id":"a/b","gated":{"x":1}}`:  true,
	} {
		var m RepoMeta
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		if got := m.Restricted(); got != want {
			t.Errorf("%s: Restricted() = %v, want %v", raw, got, want)
		}
	}
}

// Regression: archive jobs (which anyone can submit) were indexed with the worker's HF token,
// so a private or gated repo the token could read was republished to the public catalog.
func TestStreamIndexPublicOnlyRefusesRestrictedRepos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/victim/secret" {
			_, _ = w.Write([]byte(`{"id":"victim/secret","sha":"0123456789abcdef0123456789abcdef01234567","private":true}`))
			return
		}
		t.Errorf("PublicOnly must stop before %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c := NewClient("hf_operator_token")
	c.BaseURL = srv.URL
	_, err := c.StreamIndexPartitions(context.Background(), IndexOptions{RepoType: "model", RepoID: "victim/secret", PublicOnly: true})
	if !errors.Is(err, ErrRestrictedRepo) {
		t.Fatalf("got %v, want ErrRestrictedRepo", err)
	}
}
