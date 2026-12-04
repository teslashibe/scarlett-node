package x

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// viewerFixture answers Viewer with rest_id 42 and screen name "own", and
// UserByRestId with profile. Every other request is a local 404.
func viewerFixture(profile string) *http.Client {
	return &http.Client{Transport: observerFixtureTransport(func(r *http.Request) (*http.Response, error) {
		body, status := `{}`, http.StatusNotFound
		switch {
		case strings.HasSuffix(r.URL.Path, "/Viewer"):
			body, status = `{"data":{"viewer":{"user_results":{"result":{"__typename":"User","rest_id":"42","legacy":{"screen_name":"own"}}}}}}`, http.StatusOK
		case strings.HasSuffix(r.URL.Path, "/UserByRestId"):
			body, status = profile, http.StatusOK
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
}

func TestViewerIdentityKeepsOwnFieldsAndRefusesAContradictingProfile(t *testing.T) {
	cookies := Cookies{AuthToken: "synthetic-auth", CT0: "synthetic-csrf"}
	for _, tc := range []struct {
		name, profile, wantName, wantScreen string
		wantErr                             bool
	}{
		// The profile is the Viewer's own: its fields are used.
		{"own profile", `{"data":{"user":{"result":{"__typename":"User","rest_id":"42","legacy":{"screen_name":"own","name":"Own Name"}}}}}`, "Own Name", "own", false},
		// A suspended or restricted account: the Viewer keeps its ID and its own screen name.
		{"unavailable", `{"data":{"user":{"result":{"__typename":"UserUnavailable","reason":"Suspended"}}}}`, "", "own", false},
		{"empty result", `{"data":{"user":{}}}`, "", "own", false},
		// Another account's profile contradicts the Viewer: the session is refused.
		{"other account", `{"data":{"user":{"result":{"__typename":"User","rest_id":"99","legacy":{"screen_name":"other"}}}}}`, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewWithContext(context.Background(), cookies, WithHTTPClient(viewerFixture(tc.profile)), WithMinRequestGap(0), WithRetry(1, 0))
			if tc.wantErr {
				if c != nil || !errors.Is(err, ErrRequestFailed) {
					t.Fatal("accepted a profile that contradicted the Viewer", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			me, err := c.Me(context.Background())
			if err != nil || me.ID != "42" || me.ScreenName != tc.wantScreen || me.Name != tc.wantName {
				t.Fatalf("viewer = %+v, %v", me, err)
			}
		})
	}
}
