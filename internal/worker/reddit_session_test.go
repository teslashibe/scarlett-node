package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	reddit "github.com/teslashibe/reddit-go"
	"github.com/teslashibe/scarlett-node/internal/localfs"
)

type fakeRedditIdentityClient struct {
	ensure func(context.Context) error
	me     func(context.Context) (*reddit.Identity, error)
}

func (f *fakeRedditIdentityClient) EnsureAccessTokenContext(ctx context.Context) error {
	if f.ensure != nil {
		return f.ensure(ctx)
	}
	return nil
}
func (f *fakeRedditIdentityClient) MeContext(ctx context.Context) (*reddit.Identity, error) {
	if f.me != nil {
		return f.me(ctx)
	}
	return &reddit.Identity{ID: "t2_fixture", Name: "Fixture-User"}, nil
}

func validRedditSessionFixture() RedditSession {
	return RedditSession{Username: "Fixture-User", Token: "synthetic-token", Cookies: map[string]string{"token_v2": "synthetic-token", "reddit_session": "synthetic-session", "csrf_token": "synthetic-csrf"}, Proxy: "socks5://user:pass@p.webshare.io:1080"}
}

func TestVerifyRedditSessionBootstrapsAndUsesMeWithStickySession(t *testing.T) {
	session := validRedditSessionFixture()
	var options *reddit.Options
	calls := []string{}
	old := newRedditIdentityClient
	newRedditIdentityClient = func(got *reddit.Options) redditIdentityClient {
		options = got
		return &fakeRedditIdentityClient{
			ensure: func(context.Context) error { calls = append(calls, "bootstrap"); return nil },
			me: func(context.Context) (*reddit.Identity, error) {
				calls = append(calls, "me")
				return &reddit.Identity{ID: "2lop85efz2", Name: "Annual-Monitor6423"}, nil
			},
		}
	}
	t.Cleanup(func() { newRedditIdentityClient = old })
	identity, err := VerifyRedditSession(context.Background(), session)
	if err != nil || identity.ID != "2lop85efz2" || identity.Username != "Annual-Monitor6423" {
		t.Fatal("authenticated identity not returned", identity, err)
	}
	if !reflect.DeepEqual(calls, []string{"bootstrap", "me"}) {
		t.Fatal("browser session was not bootstrapped before MeContext", calls)
	}
	if options == nil || options.Token != session.Token || options.ProxyURL != session.Proxy || !options.PublicHTMLFallback || !reflect.DeepEqual(options.Cookies, session.Cookies) {
		t.Fatal("token, cookies or sticky proxy were not preserved", options)
	}
}

func TestVerifyRedditSessionRejectsFailuresAndMalformedIdentity(t *testing.T) {
	for name, client := range map[string]*fakeRedditIdentityClient{
		"bootstrap": {ensure: func(context.Context) error { return errors.New("synthetic bootstrap failure") }},
		"me":        {me: func(context.Context) (*reddit.Identity, error) { return nil, errors.New("synthetic provider failure") }},
		"missing":   {me: func(context.Context) (*reddit.Identity, error) { return &reddit.Identity{}, nil }},
		"wrong id": {me: func(context.Context) (*reddit.Identity, error) {
			return &reddit.Identity{ID: "t1_fixture", Name: "fixture"}, nil
		}},
		"wrong name": {me: func(context.Context) (*reddit.Identity, error) {
			return &reddit.Identity{ID: "t2_fixture", Name: "not a reddit username"}, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			old := newRedditIdentityClient
			newRedditIdentityClient = func(*reddit.Options) redditIdentityClient { return client }
			t.Cleanup(func() { newRedditIdentityClient = old })
			if identity, err := VerifyRedditSession(context.Background(), validRedditSessionFixture()); err == nil || identity.ID != "" {
				t.Fatal("invalid verification result accepted", identity, err)
			}
		})
	}
}

func TestReadRedditSessionAcceptsSavedSchemaAndBindsStamp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "r01.json")
	session := validRedditSessionFixture()
	session.Cookies["g_state"] = `{"i_l":0,"nested":"quotes and braces stay intact"}`
	session.Cookies["large"] = strings.Repeat("x", 9000)
	raw, _ := json.Marshal(session)
	if err := localfs.WriteAtomic(path, raw, true); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRedditSession(path)
	if err != nil || !reflect.DeepEqual(got, session) || !RedditConfigured(path) || RedditSessionStamp(path) == "" {
		t.Fatal("saved Reddit session rejected", got, err)
	}
	if err := localfs.WriteAtomic(path, []byte(`{"token":"different-oauth-token"}`), true); err != nil {
		t.Fatal(err)
	}
	if RedditSessionStamp(path) == "" {
		t.Fatal("OAuth-only session was not accepted")
	}
}

func TestReadRedditSessionRejectsMalformedPublicAndIncompleteSessions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "session.json")
	for _, raw := range []string{
		`{}`,
		`{"token":"browser-token","cookies":{"token_v2":"browser-token"}}`,
		`{"token":"token","proxy":"file:///tmp/proxy"}`,
		`{"token":"token","cookies":{"":"value"}}`,
		`{"token":"token","unknown":true}`,
		`{"token":"token"} {"token":"other"}`,
	} {
		if err := localfs.WriteAtomic(path, []byte(raw), true); err != nil {
			t.Fatal(err)
		}
		if RedditConfigured(path) || RedditSessionStamp(path) != "" {
			t.Fatal("invalid Reddit session accepted", raw)
		}
	}
	valid, _ := json.Marshal(RedditSession{Token: "oauth-token"})
	if err := localfs.WriteAtomic(path, valid, true); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if runtimePublic(path) {
			t.Fatal("unexpected public fixture")
		}
		if err := os.Chmod(path, 0644); err == nil {
			if RedditConfigured(path) {
				t.Fatal("shared Reddit session accepted")
			}
		}
	}
	// Windows OpenPrivate tests cover the ACL sharing rejection; Unix mode
	// permission bits do not describe that platform's access control.

}

func runtimePublic(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().Perm()&0077 != 0
}
