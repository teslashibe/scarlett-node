package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	reddit "github.com/teslashibe/reddit-go"
	"github.com/teslashibe/scarlett-node/internal/localfs"
)

const maxRedditSessionBytes = 65536

// RedditSession is the private credential schema saved by the Reddit login
// harvester. Proxy is part of the credential's sticky network affinity and is
// always forwarded to reddit-go for authenticated requests.
type RedditSession struct {
	Username string            `json:"username,omitempty"`
	Token    string            `json:"token"`
	Cookies  map[string]string `json:"cookies,omitempty"`
	Proxy    string            `json:"proxy,omitempty"`
}

// VerifiedRedditIdentity is the stable user returned by Reddit's authenticated
// /api/v1/me endpoint. Stamp binds it to exact private session file content.
type VerifiedRedditIdentity struct {
	ID       string `json:"id"`
	Username string `json:"username,omitempty"`
	Stamp    string `json:"stamp,omitempty"`
}

func validRedditUsername(name string) bool {
	if len(name) > 32 {
		return false
	}
	for _, ch := range name {
		if ch != '_' && ch != '-' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func validRedditUserID(id string) bool {
	raw := strings.TrimPrefix(id, "t2_")
	if len(raw) < 1 || len(raw) > 61 {
		return false
	}
	for _, ch := range raw {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func validRedditSession(session RedditSession) bool {
	if len(session.Token) == 0 || len(session.Token) > 16384 || strings.ContainsAny(session.Token, "\x00\r\n") || !validRedditUsername(session.Username) || len(session.Proxy) > 4096 || session.Proxy != "" && !validStoredProxy(session.Proxy) || len(session.Cookies) > 128 {
		return false
	}
	for name, value := range session.Cookies {
		if name == "" || len(name) > 128 || len(value) > 16384 || strings.ContainsAny(name, "=;\x00\r\n") || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	// A token_v2 browser credential needs its web session and CSRF cookie to
	// mint the OAuth bearer used by MeContext. Already-minted OAuth tokens may
	// be used without cookies.
	if session.Token == session.Cookies["token_v2"] {
		return session.Cookies["reddit_session"] != "" && session.Cookies["csrf_token"] != ""
	}
	return true
}

// ParseRedditSession validates a private import using the same schema as a stored session.
func ParseRedditSession(raw []byte) (RedditSession, bool) {
	var session RedditSession
	if len(raw) > maxRedditSessionBytes || decodePrivateJSON(raw, &session) != nil || !validRedditSession(session) {
		return RedditSession{}, false
	}
	return session, true
}

func readRedditSession(path string) (RedditSession, string, error) {
	var session RedditSession
	file, err := localfs.OpenPrivate(path)
	if err != nil {
		return session, "", errors.New("local Reddit session unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() < 1 || info.Size() > maxRedditSessionBytes {
		return session, "", errors.New("Reddit session file must be private, regular and bounded")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxRedditSessionBytes+1))
	if err != nil || len(raw) < 1 || len(raw) > maxRedditSessionBytes {
		return session, "", errors.New("Reddit session file unreadable")
	}
	defer clear(raw)
	session, ok := ParseRedditSession(raw)
	if !ok {
		return RedditSession{}, "", errors.New("invalid or unsupported Reddit session")
	}
	sum := sha256.Sum256(raw)
	return session, hex.EncodeToString(sum[:]), nil
}

func RedditConfigured(path string) bool {
	_, _, err := readRedditSession(path)
	return err == nil
}

// RedditSessionStamp returns the private, locally valid session content
// fingerprint. An empty stamp means invalid credentials.
func RedditSessionStamp(path string) string {
	_, stamp, _ := readRedditSession(path)
	return stamp
}

// ReadRedditSession returns a validated session for account verification. Its
// cookie map belongs to the returned session and may be adjusted by the caller.
func ReadRedditSession(path string) (RedditSession, error) {
	session, _, err := readRedditSession(path)
	return session, err
}

type redditIdentityClient interface {
	EnsureAccessTokenContext(context.Context) error
	MeContext(context.Context) (*reddit.Identity, error)
}

var newRedditIdentityClient = func(options *reddit.Options) redditIdentityClient {
	return reddit.New(options)
}

// VerifyRedditSession validates the session's own credentials with MeContext.
// Browser sessions first mint their OAuth token through the same sticky proxy.
func VerifyRedditSession(ctx context.Context, session RedditSession) (VerifiedRedditIdentity, error) {
	if !validRedditSession(session) {
		return VerifiedRedditIdentity{}, errors.New("invalid Reddit session")
	}
	client := newRedditIdentityClient(&reddit.Options{Token: session.Token, Cookies: session.Cookies, ProxyURL: session.Proxy})
	var bootErr error
	for attempt := 0; attempt < 3; attempt++ {
		bootErr = client.EnsureAccessTokenContext(ctx)
		if bootErr == nil || errors.Is(bootErr, reddit.ErrUnauthorized) || ctx.Err() != nil {
			break
		}
	}
	if bootErr != nil {
		return VerifiedRedditIdentity{}, bootErr
	}
	identity, err := client.MeContext(ctx)
	if err != nil || identity == nil || !validRedditUserID(identity.ID) || identity.Name == "" || !validRedditUsername(identity.Name) {
		return VerifiedRedditIdentity{}, errors.New("authenticated Reddit identity unavailable")
	}
	return VerifiedRedditIdentity{ID: identity.ID, Username: identity.Name}, nil
}
