package reddit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	nativeTestSelf      = "@t2_self:reddit.com"
	nativeTestRecipient = "@t2_recipient:reddit.com"
	nativeTestRoom      = "!direct:reddit.com"
)

type nativeFixtureRoundTripFunc func(*http.Request) (*http.Response, error)

func (f nativeFixtureRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// All native fixtures replace the transport before an operation can run.
func nativeFixtureClient(t *testing.T, handler nativeFixtureRoundTripFunc) *Client {
	t.Helper()
	c := New(&Options{Token: "fixture-access-token"})
	c.httpClient.Transport = handler
	c.minGap = time.Nanosecond
	return c
}

func nativeFixtureResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func nativeFixtureJSON(t *testing.T, value any) string {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func nativeFixtureThing(name string) map[string]any {
	if name == "t3_post" {
		return map[string]any{"kind": "t3", "data": map[string]any{
			"name": name, "id": "post", "subreddit": "unit", "author": "original",
			"title": "A source post", "locked": false, "archived": false,
			"permalink": "/r/unit/comments/post/a_source_post/",
		}}
	}
	if name == "t1_parent" {
		return map[string]any{"kind": "t1", "data": map[string]any{
			"name": name, "id": "parent", "subreddit": "unit", "author": "recipient",
			"parent_id": "t3_post", "link_id": "t3_post", "body": "A source comment",
			"locked": false, "archived": false,
		}}
	}
	return nil
}

func nativeFixtureInfo(t *testing.T, req *http.Request, overrides map[string]map[string]any) *http.Response {
	t.Helper()
	if req.Method != http.MethodGet || req.URL.Path != "/api/info" || req.URL.Query().Get("raw_json") != "1" {
		t.Fatalf("unexpected thing read: %s %s", req.Method, req.URL)
	}
	children := make([]map[string]any, 0)
	for _, name := range strings.Split(req.URL.Query().Get("id"), ",") {
		thing, exists := overrides[name]
		if !exists {
			thing = nativeFixtureThing(name)
		}
		if thing != nil {
			children = append(children, thing)
		}
	}
	return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]any{
		"kind": "Listing", "data": map[string]any{"children": children},
	}))
}

func nativeFixtureRead(t *testing.T, req *http.Request, overrides map[string]map[string]any) (*http.Response, bool) {
	t.Helper()
	if req.Method == http.MethodGet && req.URL.Path == "/api/v1/me" {
		return nativeFixtureResponse(http.StatusOK, `{"id":"self","name":"sender"}`), true
	}
	if req.Method == http.MethodGet && req.URL.Path == "/api/info" {
		return nativeFixtureInfo(t, req, overrides), true
	}
	return nil, false
}

func nativeFixtureWriteError(t *testing.T, err error, uncertain bool) *WriteError {
	t.Helper()
	var writeErr *WriteError
	if !errors.As(err, &writeErr) {
		t.Fatalf("error = %v, want *WriteError", err)
	}
	if writeErr.Uncertain != uncertain {
		t.Fatalf("Uncertain = %t for %v, want %t", writeErr.Uncertain, writeErr, uncertain)
	}
	return writeErr
}

func nativeFixtureCommentInput() CommentInput {
	return CommentInput{Subreddit: "unit", PostFullname: "t3_post", ParentFullname: "t1_parent", Body: "Exact approved reply\nwith a second line & punctuation"}
}

func nativeFixtureComment(body, parent, post, author string) map[string]any {
	return map[string]any{"kind": "t1", "data": map[string]any{
		"id": "new", "name": "t1_new", "subreddit": "unit", "author": author,
		"parent_id": parent, "link_id": post, "body": body,
		"permalink": "/r/unit/comments/post/a_source_post/new/",
	}}
}

func TestNativeCommentDoesNotReplayDispatchedWrite(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		loss     error
		redirect string
	}{
		{name: "transport loss", loss: io.ErrUnexpectedEOF},
		{name: "deadline after dispatch", loss: context.DeadlineExceeded},
		{name: "server failure", status: http.StatusServiceUnavailable, body: `{"error":503}`},
		{name: "application server failure with HTTP success", status: http.StatusOK, body: `{"error":500}`},
		{name: "temporary redirect", status: http.StatusTemporaryRedirect, body: `{}`, redirect: "https://oauth.reddit.com/api/comment?replayed=1"},
		{name: "permanent redirect", status: http.StatusPermanentRedirect, body: `{}`, redirect: "https://elsewhere.invalid/stolen"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Host != "oauth.reddit.com" || req.URL.Path != "/api/comment" || req.URL.RawQuery != "" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				if req.GetBody != nil {
					t.Error("unsafe request exposes a replayable GetBody")
				}
				if tc.loss != nil {
					return nil, tc.loss
				}
				response := nativeFixtureResponse(tc.status, tc.body)
				if tc.redirect != "" {
					response.Header.Set("Location", tc.redirect)
				}
				return response, nil
			})
			receipt, err := c.CommentContext(context.Background(), nativeFixtureCommentInput())
			if receipt != nil {
				t.Fatalf("receipt = %+v after unproved write", receipt)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeCommentApplicationRejectionAndCooldown(t *testing.T) {
	for _, code := range []string{"USER_REQUIRED", "RATELIMIT", "QUOTA_FILLED"} {
		t.Run(code, func(t *testing.T) {
			writes := 0
			before := time.Now()
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/comment" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]any{
					"json": map[string]any{"errors": [][]string{{code, "try again in 8 minutes", "ratelimit"}}},
				})), nil
			})
			receipt, err := c.CommentContext(context.Background(), nativeFixtureCommentInput())
			if receipt != nil {
				t.Fatalf("rejected write returned %+v", receipt)
			}
			writeErr := nativeFixtureWriteError(t, err, false)
			if writeErr.Code != code || writeErr.Status != http.StatusOK || writes != 1 {
				t.Fatalf("error = %+v, write attempts = %d", writeErr, writes)
			}
			if code == "RATELIMIT" || code == "QUOTA_FILLED" {
				if !errors.Is(err, ErrRateLimited) || writeErr.RetryAt.Before(before.Add(8*time.Minute)) || writeErr.RetryAt.After(time.Now().Add(8*time.Minute+time.Second)) {
					t.Fatalf("cooldown error = %+v", writeErr)
				}
				if c.RateLimit().Reset.Before(writeErr.RetryAt) {
					t.Fatal("provider cooldown was not retained by the client")
				}
			} else if !writeErr.RetryAt.IsZero() {
				t.Fatalf("non-rate-limit rejection has RetryAt %v", writeErr.RetryAt)
			}
		})
	}
}

func TestNativeCommentDefiniteHTTPRejection(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			writes := 0
			before := time.Now()
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/comment" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				response := nativeFixtureResponse(status, `<html>Provider rejection</html>`)
				response.Header.Set("Retry-After", "7")
				return response, nil
			})
			receipt, err := c.CommentContext(context.Background(), nativeFixtureCommentInput())
			if receipt != nil {
				t.Fatalf("rejected write returned receipt: %+v", receipt)
			}
			writeErr := nativeFixtureWriteError(t, err, false)
			if writeErr.Status != status || writes != 1 {
				t.Fatalf("error = %+v, writes = %d", writeErr, writes)
			}
			if status == http.StatusUnauthorized && !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("unauthorized write error = %v", err)
			}
			if status == http.StatusTooManyRequests && (!errors.Is(err, ErrRateLimited) || writeErr.RetryAt.Before(before.Add(7*time.Second))) {
				t.Fatalf("rate limit error = %+v", writeErr)
			}
		})
	}
}

func TestNativeCommentReceiptRequiresExactAssociation(t *testing.T) {
	input := nativeFixtureCommentInput()
	for _, tc := range []struct {
		name string
		body string
		info map[string]any
	}{
		{name: "malformed", body: `{"json":`},
		{name: "empty response", body: `{}`},
		{name: "empty receipt", body: `{"json":{"errors":[],"data":{"things":[]}}}`},
		{name: "wrong parent", info: nativeFixtureComment(input.Body, "t1_other", input.PostFullname, "sender")},
		{name: "wrong post", info: nativeFixtureComment(input.Body, input.ParentFullname, "t3_other", "sender")},
		{name: "wrong author", info: nativeFixtureComment(input.Body, input.ParentFullname, input.PostFullname, "someoneelse")},
		{name: "changed exact text", info: nativeFixtureComment("unapproved replacement", input.ParentFullname, input.PostFullname, "sender")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.info != nil {
				tc.body = nativeFixtureJSON(t, map[string]any{"json": map[string]any{"errors": []any{}, "data": map[string]any{"things": []any{tc.info}}}})
			}
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, map[string]map[string]any{"t1_new": tc.info}); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/comment" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, tc.body), nil
			})
			receipt, err := c.CommentContext(context.Background(), input)
			if receipt != nil {
				t.Fatalf("unrelated or absent receipt accepted: %+v", receipt)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeCommentChecksParentAncestryBeforeDispatch(t *testing.T) {
	wrongParent := nativeFixtureThing("t1_parent")
	wrongParent["data"].(map[string]any)["link_id"] = "t3_other"
	writes := 0
	c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
		if response, ok := nativeFixtureRead(t, req, map[string]map[string]any{"t1_parent": wrongParent}); ok {
			return response, nil
		}
		writes++
		t.Fatalf("ancestry mismatch dispatched %s %s", req.Method, req.URL)
		return nil, errors.New("unexpected write")
	})
	receipt, err := c.CommentContext(context.Background(), nativeFixtureCommentInput())
	if receipt != nil || err == nil {
		t.Fatalf("receipt = %+v, error = %v for wrong post ancestry", receipt, err)
	}
	nativeFixtureWriteError(t, err, false)
	if writes != 0 {
		t.Fatalf("write attempts = %d, want 0", writes)
	}
}

func TestNativeCommentCompletesSparseReceiptWithSafeRead(t *testing.T) {
	input := nativeFixtureCommentInput()
	writes, associatedReads := 0, 0
	c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && req.URL.Path == "/api/info" && req.URL.Query().Get("id") == "t1_new" {
			associatedReads++
			return nativeFixtureInfo(t, req, map[string]map[string]any{"t1_new": nativeFixtureComment(input.Body, input.ParentFullname, input.PostFullname, "sender")}), nil
		}
		if response, ok := nativeFixtureRead(t, req, nil); ok {
			return response, nil
		}
		if req.Method != http.MethodPost || req.URL.Path != "/api/comment" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		writes++
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if req.PostForm.Get("thing_id") != input.ParentFullname || req.PostForm.Get("text") != input.Body || req.PostForm.Get("api_type") != "json" {
			t.Errorf("comment form = %v", req.PostForm)
		}
		return nativeFixtureResponse(http.StatusOK, `{"json":{"errors":[],"data":{"things":[{"kind":"t1","data":{"id":"new"}}]}}}`), nil
	})
	receipt, err := c.CommentContext(context.Background(), input)
	if err != nil || receipt == nil || receipt.Fullname != "t1_new" || receipt.ParentFullname != input.ParentFullname || receipt.PostFullname != input.PostFullname || receipt.URL != "https://www.reddit.com/r/unit/comments/post/_/new/" {
		t.Fatalf("receipt = %+v, error = %v", receipt, err)
	}
	if writes != 1 || associatedReads != 1 {
		t.Fatalf("writes = %d, receipt reads = %d", writes, associatedReads)
	}
}

func nativeFixturePost(input PostInput) map[string]any {
	return map[string]any{"kind": "t3", "data": map[string]any{
		"id": "new", "name": "t3_new", "subreddit": input.Subreddit, "author": "sender", "title": input.Title,
		"selftext": input.Body, "url": input.URL, "is_self": input.Kind == "self",
		"over_18": input.NSFW, "spoiler": input.Spoiler, "send_replies": input.SendReplies,
		"link_flair_template_id": input.FlairID, "link_flair_text": input.FlairText,
		"permalink": "/r/unit/comments/new/an_approved_post/",
	}}
}

func TestNativeSubmitEncodesOneApprovedPostAndAssociatesReceipt(t *testing.T) {
	for _, kind := range []string{"self", "link"} {
		t.Run(kind, func(t *testing.T) {
			input := PostInput{Subreddit: "unit", Kind: kind, Title: "Exact title & punctuation", FlairID: "flair-123", FlairText: "Custom & exact", NSFW: true, Spoiler: true, SendReplies: false}
			if kind == "self" {
				input.Body = "Exact body\nSecond line & punctuation"
			} else {
				input.URL = "https://example.test/article?a=one&b=two"
			}
			writes, associatedReads := 0, 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet && req.URL.Path == "/api/info" {
					if req.URL.Query().Get("id") == "t3_new" {
						associatedReads++
					}
					return nativeFixtureInfo(t, req, map[string]map[string]any{"t3_new": nativeFixturePost(input)}), nil
				}
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/submit" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				if err := req.ParseForm(); err != nil {
					t.Fatal(err)
				}
				want := url.Values{"api_type": {"json"}, "sr": {input.Subreddit}, "kind": {kind}, "title": {input.Title}, "flair_id": {input.FlairID}, "flair_text": {input.FlairText}, "nsfw": {"true"}, "spoiler": {"true"}, "sendreplies": {"false"}}
				if kind == "self" {
					want.Set("text", input.Body)
				} else {
					want.Set("url", input.URL)
				}
				for key, values := range want {
					if !reflect.DeepEqual(req.PostForm[key], values) {
						t.Errorf("form[%s] = %q, want %q", key, req.PostForm[key], values)
					}
				}
				if kind == "self" && req.PostForm.Has("url") || kind == "link" && req.PostForm.Has("text") {
					t.Errorf("submission contains an extra destination field: %v", req.PostForm)
				}
				return nativeFixtureResponse(http.StatusOK, `{"json":{"errors":[],"data":{"name":"t3_new","id":"new","url":"https://www.reddit.com/r/unit/comments/new/an_approved_post/"}}}`), nil
			})
			receipt, err := c.SubmitPostContext(context.Background(), input)
			if err != nil {
				t.Fatalf("SubmitPostContext: %v", err)
			}
			if receipt == nil || receipt.Fullname != "t3_new" || receipt.Subreddit != "unit" || receipt.URL != "https://www.reddit.com/r/unit/comments/new/" || writes != 1 || associatedReads != 1 {
				t.Fatalf("receipt = %+v, writes = %d, associated reads = %d", receipt, writes, associatedReads)
			}
		})
	}
}

func TestNativeReceiptURLsUseVerifiedObjectIdentity(t *testing.T) {
	for _, operation := range []string{"comment", "post"} {
		t.Run(operation, func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				permalink string
			}{
				{name: "missing permalink"},
				{name: "wrong subreddit", permalink: "/r/unrelated/comments/post/_/new/"},
				{name: "wrong root post", permalink: "/r/unit/comments/unrelated/_/new/"},
				{name: "wrong comment object", permalink: "/r/unit/comments/post/_/unrelated/"},
				{name: "arbitrary Reddit URL", permalink: "https://www.reddit.com/settings/account?unrelated=1"},
				{name: "external URL", permalink: "https://unrelated.fixture.invalid/receipt"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					commentInput := nativeFixtureCommentInput()
					postInput := PostInput{Subreddit: "unit", Kind: "self", Title: "Approved title", Body: "Approved body"}
					thing := nativeFixtureComment(commentInput.Body, commentInput.ParentFullname, commentInput.PostFullname, "sender")
					wantFullname, wantURL, endpoint := "t1_new", "https://www.reddit.com/r/unit/comments/post/_/new/", "/api/comment"
					if operation == "post" {
						thing = nativeFixturePost(postInput)
						wantFullname, wantURL, endpoint = "t3_new", "https://www.reddit.com/r/unit/comments/new/", "/api/submit"
					}
					if tc.permalink == "" {
						delete(thing["data"].(map[string]any), "permalink")
					} else {
						thing["data"].(map[string]any)["permalink"] = tc.permalink
					}
					writes := 0
					c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
						if response, ok := nativeFixtureRead(t, req, map[string]map[string]any{wantFullname: thing}); ok {
							return response, nil
						}
						if req.Method != http.MethodPost || req.URL.Host != "oauth.reddit.com" || req.URL.Path != endpoint {
							t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
						}
						writes++
						data := map[string]any{"things": []any{thing}}
						if operation == "post" {
							data = map[string]any{"id": "new", "name": "t3_new"}
							if tc.permalink != "" {
								data["url"] = tc.permalink
							}
						}
						return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]any{"json": map[string]any{"errors": []any{}, "data": data}})), nil
					})
					var receipt *WriteReceipt
					var err error
					if operation == "comment" {
						receipt, err = c.CommentContext(context.Background(), commentInput)
					} else {
						receipt, err = c.SubmitPostContext(context.Background(), postInput)
					}
					if err != nil || receipt == nil || receipt.Fullname != wantFullname || receipt.ExternalID != "new" || receipt.URL != wantURL {
						t.Fatalf("receipt = %+v, error = %v, canonical URL = %q", receipt, err, wantURL)
					}
					if writes != 1 {
						t.Fatalf("write attempts = %d, want 1", writes)
					}
				})
			}
		})
	}
}

func TestNativeSubmitRejectsUnprovedApprovedFlags(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		value any
	}{
		{name: "different NSFW", field: "over_18", value: false},
		{name: "different spoiler", field: "spoiler", value: false},
		{name: "different reply setting", field: "send_replies", value: true},
		{name: "different flair", field: "link_flair_template_id", value: "other-flair"},
		{name: "different flair text", field: "link_flair_text", value: "Unapproved text"},
		{name: "missing NSFW", field: "over_18"},
		{name: "missing reply setting", field: "send_replies"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := PostInput{Subreddit: "unit", Kind: "self", Title: "Approved title", Body: "Approved body", NSFW: true, Spoiler: true, SendReplies: false, FlairID: "flair-123", FlairText: "Approved flair"}
			thing := nativeFixturePost(input)
			if tc.value == nil {
				delete(thing["data"].(map[string]any), tc.field)
			} else {
				thing["data"].(map[string]any)[tc.field] = tc.value
			}
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, map[string]map[string]any{"t3_new": thing}); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/submit" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, `{"json":{"errors":[],"data":{"name":"t3_new","id":"new"}}}`), nil
			})
			receipt, err := c.SubmitPostContext(context.Background(), input)
			if receipt != nil {
				t.Fatalf("unproved options accepted: %+v", receipt)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func nativeFixtureMembers(t *testing.T, memberships map[string]string) string {
	t.Helper()
	return nativeFixtureMembersForRoom(t, nativeTestRoom, memberships)
}

func nativeFixtureMembersForRoom(t *testing.T, roomID string, memberships map[string]string) string {
	t.Helper()
	chunk := make([]any, 0, len(memberships))
	for user, membership := range memberships {
		chunk = append(chunk, map[string]any{"type": "m.room.member", "room_id": roomID, "state_key": user, "content": map[string]string{"membership": membership}})
	}
	return nativeFixtureJSON(t, map[string]any{"chunk": chunk})
}

func nativeFixtureChatRead(t *testing.T, req *http.Request, members string) (*http.Response, bool) {
	t.Helper()
	if req.Method != http.MethodGet || req.URL.Host != "matrix.redditspace.com" {
		return nil, false
	}
	if req.URL.Path == "/_matrix/client/r0/account/whoami" {
		return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]string{"user_id": nativeTestSelf})), true
	}
	if req.URL.Path == "/_matrix/client/r0/rooms/"+nativeTestRoom+"/members" {
		return nativeFixtureResponse(http.StatusOK, members), true
	}
	return nil, false
}

func TestNativeDirectRoomRequiresExactActiveMemberPair(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members map[string]string
		valid   bool
	}{
		{name: "joined pair", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"}, valid: true},
		{name: "invited recipient", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "invite"}, valid: true},
		{name: "left member", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join", "@t2_old:reddit.com": "leave"}, valid: true},
		{name: "group joined", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join", "@t2_other:reddit.com": "join"}},
		{name: "group invited", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join", "@t2_other:reddit.com": "invite"}},
		{name: "wrong recipient", members: map[string]string{nativeTestSelf: "join", "@t2_other:reddit.com": "join"}},
		{name: "self absent", members: map[string]string{nativeTestRecipient: "join"}},
		{name: "self invited", members: map[string]string{nativeTestSelf: "invite", nativeTestRecipient: "join"}},
		{name: "recipient left", members: map[string]string{nativeTestSelf: "join", nativeTestRecipient: "leave"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, tc.members)); ok {
					return response, nil
				}
				t.Fatalf("membership verification made unexpected request: %s %s", req.Method, req.URL)
				return nil, errors.New("unexpected request")
			})
			room, err := c.DirectRoomContext(context.Background(), nativeTestSelf, nativeTestRecipient, nativeTestRoom)
			if tc.valid {
				if err != nil || room == nil || room.RoomID != nativeTestRoom || room.SelfMatrixUserID != nativeTestSelf || room.RecipientMatrixUserID != nativeTestRecipient {
					t.Fatalf("room = %+v, error = %v", room, err)
				}
			} else if err == nil || room != nil {
				t.Fatalf("unsafe member set returned room = %+v, error = %v", room, err)
			}
		})
	}
}

func TestNativeDirectMessageUsesStableTransactionAndNonemptyReceipt(t *testing.T) {
	for _, responseBody := range []string{`{"event_id":"$approved-event:reddit.com"}`, `{}`, `{"event_id":""}`} {
		t.Run(responseBody, func(t *testing.T) {
			input := DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_batch_42_item_9", Body: "Exact approved direct message\nwith & punctuation"}
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"})); ok {
					return response, nil
				}
				if req.Method != http.MethodPut || req.URL.Path != "/_matrix/client/r0/rooms/"+nativeTestRoom+"/send/m.room.message/"+input.TransactionID {
					t.Fatalf("unexpected direct send: %s %s", req.Method, req.URL)
				}
				writes++
				var payload map[string]string
				if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(payload, map[string]string{"msgtype": "m.text", "body": input.Body}) {
					t.Errorf("send payload = %v", payload)
				}
				return nativeFixtureResponse(http.StatusOK, responseBody), nil
			})
			receipt, err := c.SendDirectMessageContext(context.Background(), input)
			if strings.Contains(responseBody, "approved-event") {
				if err != nil || receipt == nil || receipt.EventID != "$approved-event:reddit.com" || receipt.TransactionID != input.TransactionID || receipt.RecipientMatrixUserID != nativeTestRecipient || receipt.RoomID != nativeTestRoom {
					t.Fatalf("receipt = %+v, error = %v", receipt, err)
				}
			} else {
				if receipt != nil {
					t.Fatalf("empty event receipt accepted: %+v", receipt)
				}
				nativeFixtureWriteError(t, err, true)
			}
			if writes != 1 {
				t.Fatalf("send attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeDirectMessageRejectsWrongSelfAndGroupBeforeDispatch(t *testing.T) {
	for _, wrongSelf := range []bool{true, false} {
		t.Run(map[bool]string{true: "wrong self", false: "group room"}[wrongSelf], func(t *testing.T) {
			input := DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_item_9", Body: "Approved message"}
			members := map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join", "@t2_other:reddit.com": "join"}
			if wrongSelf {
				input.SelfMatrixUserID = "@t2_someoneelse:reddit.com"
			}
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, members)); ok {
					return response, nil
				}
				t.Fatalf("unverified chat dispatched %s %s", req.Method, req.URL)
				return nil, errors.New("unexpected write")
			})
			receipt, err := c.SendDirectMessageContext(context.Background(), input)
			if receipt != nil || err == nil {
				t.Fatalf("receipt = %+v, error = %v", receipt, err)
			}
			nativeFixtureWriteError(t, err, false)
		})
	}
}

func TestNativeDirectMessageRejectsMalformedMembershipBeforeDispatch(t *testing.T) {
	member := func(room, user, membership string) map[string]any {
		return map[string]any{"type": "m.room.member", "room_id": room, "state_key": user, "content": map[string]string{"membership": membership}}
	}
	for _, tc := range []struct {
		name   string
		change func([]any) []any
	}{
		{name: "member pair from another room", change: func(chunk []any) []any {
			for _, value := range chunk {
				value.(map[string]any)["room_id"] = "!unrelated:reddit.com"
			}
			return chunk
		}},
		{name: "missing room ID", change: func(chunk []any) []any {
			delete(chunk[0].(map[string]any), "room_id")
			return chunk
		}},
		{name: "unknown third membership", change: func(chunk []any) []any {
			return append(chunk, member(nativeTestRoom, "@t2_other:reddit.com", "unrecognized"))
		}},
		{name: "missing third membership", change: func(chunk []any) []any {
			third := member(nativeTestRoom, "@t2_other:reddit.com", "")
			delete(third["content"].(map[string]string), "membership")
			return append(chunk, third)
		}},
		{name: "duplicate current member", change: func(chunk []any) []any {
			return append(chunk, member(nativeTestRoom, nativeTestRecipient, "join"))
		}},
		{name: "duplicate inactive state for current member", change: func(chunk []any) []any {
			return append(chunk, member(nativeTestRoom, nativeTestRecipient, "leave"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunk := tc.change([]any{member(nativeTestRoom, nativeTestSelf, "join"), member(nativeTestRoom, nativeTestRecipient, "join")})
			body := nativeFixtureJSON(t, map[string]any{"chunk": chunk})
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, body); ok {
					return response, nil
				}
				t.Fatalf("malformed membership dispatched %s %s", req.Method, req.URL)
				return nil, errors.New("unexpected write")
			})
			receipt, err := c.SendDirectMessageContext(context.Background(), DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_item_9", Body: "Approved message"})
			if receipt != nil || err == nil {
				t.Fatalf("receipt = %+v, error = %v", receipt, err)
			}
			nativeFixtureWriteError(t, err, false)
		})
	}
}

func TestNativeCommentContradictoryRejectionAndReceiptIsUncertain(t *testing.T) {
	input := nativeFixtureCommentInput()
	for _, tc := range []struct {
		name string
		code string
		data map[string]any
	}{
		{name: "cooldown with comment thing", code: "RATELIMIT", data: map[string]any{"things": []any{nativeFixtureComment(input.Body, input.ParentFullname, input.PostFullname, "sender")}}},
		{name: "cooldown with ID", code: "RATELIMIT", data: map[string]any{"id": "new"}},
		{name: "auth failure with name", code: "USER_REQUIRED", data: map[string]any{"name": "t1_new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			body := nativeFixtureJSON(t, map[string]any{"json": map[string]any{"errors": [][]string{{tc.code, "try again in 8 minutes", "ratelimit"}}, "data": tc.data}})
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/comment" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, body), nil
			})
			receipt, err := c.CommentContext(context.Background(), input)
			if receipt != nil {
				t.Fatalf("contradictory response returned receipt: %+v", receipt)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeMatrixContradictoryRejectionAndReceiptIsUncertain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		create bool
		body   string
	}{
		{name: "cooldown with event", body: `{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":8000,"event_id":"$new:reddit.com"}`},
		{name: "auth failure with event", body: `{"errcode":"M_UNKNOWN_TOKEN","event_id":"$new:reddit.com"}`},
		{name: "room rejection with room ID", create: true, body: `{"errcode":"M_FORBIDDEN","room_id":"!direct:reddit.com"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"})); ok {
					return response, nil
				}
				if tc.create {
					if req.Method != http.MethodPost || req.URL.Path != "/_matrix/client/r0/createRoom" {
						t.Fatalf("unexpected create: %s %s", req.Method, req.URL)
					}
				} else if req.Method != http.MethodPut || !strings.HasSuffix(req.URL.Path, "/send/m.room.message/approved_item_9") {
					t.Fatalf("unexpected send: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, tc.body), nil
			})
			var err error
			if tc.create {
				var room *DirectRoom
				room, err = c.CreateDirectRoomContext(context.Background(), nativeTestSelf, nativeTestRecipient)
				if room != nil {
					t.Fatalf("contradictory response returned room: %+v", room)
				}
			} else {
				var receipt *WriteReceipt
				receipt, err = c.SendDirectMessageContext(context.Background(), DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_item_9", Body: "Approved message"})
				if receipt != nil {
					t.Fatalf("contradictory response returned receipt: %+v", receipt)
				}
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeDirectMessageDoesNotReplayLostEventWrite(t *testing.T) {
	for _, status := range []int{0, http.StatusBadGateway, http.StatusTemporaryRedirect} {
		t.Run(map[int]string{0: "transport loss", http.StatusBadGateway: "server failure", http.StatusTemporaryRedirect: "redirect"}[status], func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"})); ok {
					return response, nil
				}
				if req.Method != http.MethodPut || !strings.HasSuffix(req.URL.Path, "/send/m.room.message/approved_item_9") {
					t.Fatalf("unexpected send: %s %s", req.Method, req.URL)
				}
				writes++
				if status == 0 {
					return nil, io.EOF
				}
				response := nativeFixtureResponse(status, `{}`)
				response.Header.Set("Location", "https://matrix.redditspace.com/replayed")
				return response, nil
			})
			receipt, err := c.SendDirectMessageContext(context.Background(), DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_item_9", Body: "Approved message"})
			if receipt != nil {
				t.Fatalf("lost send returned receipt: %+v", receipt)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeWriteErrorsRetainUncertaintyAndSanitizeProviderCodes(t *testing.T) {
	const privateProviderValue = "private_provider_content_fixture"
	for _, tc := range []struct {
		name      string
		body      string
		uncertain bool
	}{
		{name: "unknown Matrix code", body: `{"errcode":"UNRECOGNIZED_PROVIDER_CODE"}`, uncertain: true},
		{name: "Matrix code carrying provider content", body: `{"errcode":"` + privateProviderValue + `","error":"also private"}`, uncertain: true},
		{name: "unknown top-level error", body: `{"error":"` + privateProviderValue + `"}`, uncertain: true},
		{name: "unknown numeric error", body: `{"error":999}`, uncertain: true},
		{name: "explicit Matrix rejection", body: `{"errcode":"M_FORBIDDEN","error":"` + privateProviderValue + `"}`},
		{name: "explicit Reddit rejection", body: `{"error":403,"message":"` + privateProviderValue + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"})); ok {
					return response, nil
				}
				if req.Method != http.MethodPut || !strings.HasSuffix(req.URL.Path, "/send/m.room.message/approved_item_9") {
					t.Fatalf("unexpected send: %s %s", req.Method, req.URL)
				}
				writes++
				return nativeFixtureResponse(http.StatusOK, tc.body), nil
			})
			receipt, err := c.SendDirectMessageContext(context.Background(), DirectMessageInput{RoomID: nativeTestRoom, SelfMatrixUserID: nativeTestSelf, RecipientMatrixUserID: nativeTestRecipient, TransactionID: "approved_item_9", Body: "Approved message"})
			if receipt != nil {
				t.Fatalf("provider error returned receipt: %+v", receipt)
			}
			writeErr := nativeFixtureWriteError(t, err, tc.uncertain)
			if strings.Contains(writeErr.Code, privateProviderValue) || strings.Contains(writeErr.Error(), privateProviderValue) {
				t.Fatalf("error exposed untrusted provider content: %+v", writeErr)
			}
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeCreateDirectRoomStagesWithoutMessage(t *testing.T) {
	for _, validMembership := range []bool{true, false} {
		t.Run(map[bool]string{true: "verified room", false: "unrelated room"}[validMembership], func(t *testing.T) {
			created := 0
			members := map[string]string{nativeTestSelf: "join", nativeTestRecipient: "invite"}
			if !validMembership {
				members = map[string]string{nativeTestSelf: "join", "@t2_other:reddit.com": "invite"}
			}
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureChatRead(t, req, nativeFixtureMembers(t, members)); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/_matrix/client/r0/createRoom" {
					t.Fatalf("staging sent unexpected request: %s %s", req.Method, req.URL)
				}
				created++
				var payload struct {
					IsDirect bool     `json:"is_direct"`
					Invite   []string `json:"invite"`
					Preset   string   `json:"preset"`
				}
				if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if !payload.IsDirect || payload.Preset != "trusted_private_chat" || !reflect.DeepEqual(payload.Invite, []string{nativeTestRecipient}) {
					t.Errorf("create-room payload = %+v", payload)
				}
				return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]string{"room_id": nativeTestRoom})), nil
			})
			room, err := c.CreateDirectRoomContext(context.Background(), nativeTestSelf, nativeTestRecipient)
			if validMembership {
				if err != nil || room == nil || room.RoomID != nativeTestRoom {
					t.Fatalf("room = %+v, error = %v", room, err)
				}
			} else {
				if room != nil {
					t.Fatalf("wrong recipient staged: %+v", room)
				}
				nativeFixtureWriteError(t, err, true)
			}
			if created != 1 {
				t.Fatalf("create-room attempts = %d, want 1", created)
			}
		})
	}
}

func TestNativeCookieSessionBootstrapsAccessToken(t *testing.T) {
	for _, suppliedToken := range []string{"browser-session-cookie", ""} {
		t.Run(map[bool]string{true: "cookie token", false: "empty token"}[suppliedToken != ""], func(t *testing.T) {
			c := New(&Options{Token: suppliedToken, Cookies: map[string]string{"token_v2": "browser-session-cookie", "reddit_session": "fixture-session", "csrf_token": "fixture-csrf"}})
			c.minGap = time.Nanosecond
			minted, identities := 0, 0
			c.httpClient.Transport = nativeFixtureRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "www.reddit.com" && req.Method == http.MethodPost && req.URL.Path == "/svc/shreddit/token" {
					minted++
					if !strings.Contains(req.Header.Get("Cookie"), "reddit_session=fixture-session") || req.Header.Get("Content-Type") != "application/json" {
						t.Errorf("bootstrap headers = %v", req.Header)
					}
					var payload map[string]string
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(payload, map[string]string{"csrf_token": "fixture-csrf"}) {
						t.Errorf("bootstrap payload = %v", payload)
					}
					return nativeFixtureResponse(http.StatusOK, `{"token":"minted-access-token","expires":1900000000}`), nil
				}
				if req.URL.Host == "oauth.reddit.com" && req.Method == http.MethodGet && req.URL.Path == "/api/v1/me" {
					identities++
					if req.Header.Get("Authorization") != "Bearer minted-access-token" {
						t.Errorf("identity request bearer = %q", req.Header.Get("Authorization"))
					}
					return nativeFixtureResponse(http.StatusOK, `{"id":"self","name":"sender"}`), nil
				}
				t.Fatalf("unexpected bootstrap request: %s %s", req.Method, req.URL)
				return nil, errors.New("unexpected request")
			})
			for i := 0; i < 2; i++ {
				identity, err := c.SelfIdentityContext(context.Background())
				if err != nil || identity == nil || identity.Fullname != "t2_self" || identity.Username != "sender" {
					t.Fatalf("identity = %+v, error = %v", identity, err)
				}
			}
			if minted != 1 || identities != 2 {
				t.Fatalf("bootstrap attempts = %d, identity reads = %d", minted, identities)
			}
			token, cookies := c.AuthSnapshot()
			if token != "minted-access-token" || cookies["token_v2"] != "browser-session-cookie" {
				t.Fatalf("bootstrap did not preserve bearer and browser session separately")
			}
		})
	}
}

func TestNativeCookieBootstrapFailureDoesNotDispatchContent(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		loss         error
		unauthorized bool
	}{
		{name: "unauthorized session", status: http.StatusUnauthorized, body: `{"error":401}`, unauthorized: true},
		{name: "malformed unauthorized response", status: http.StatusUnauthorized, body: `<html>Login required</html>`, unauthorized: true},
		{name: "empty token", status: http.StatusOK, body: `{"token":""}`, unauthorized: true},
		{name: "missing token", status: http.StatusOK, body: `{}`, unauthorized: true},
		{name: "transport loss", loss: io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(&Options{Token: "browser-session-cookie", UserAgent: "fixture-user-agent", ProxyURL: "http://proxy.fixture.invalid:8080", Cookies: map[string]string{"token_v2": "browser-session-cookie", "reddit_session": "fixture-session", "csrf_token": "fixture-csrf"}})
			c.minGap = time.Nanosecond
			requests := 0
			c.httpClient.Transport = nativeFixtureRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "www.reddit.com" || req.Method != http.MethodPost || req.URL.Path != "/svc/shreddit/token" {
					t.Fatalf("failed bootstrap dispatched content/read: %s %s", req.Method, req.URL)
				}
				requests++
				if req.Header.Get("User-Agent") != "fixture-user-agent" || !strings.Contains(req.Header.Get("Cookie"), "reddit_session=fixture-session") || req.Header.Get("Content-Type") != "application/json" {
					t.Errorf("bootstrap lost configured session headers: %v", req.Header)
				}
				if tc.loss != nil {
					return nil, tc.loss
				}
				return nativeFixtureResponse(tc.status, tc.body), nil
			})
			receipt, err := c.CommentContext(context.Background(), nativeFixtureCommentInput())
			if receipt != nil {
				t.Fatalf("bootstrap failure returned receipt: %+v", receipt)
			}
			nativeFixtureWriteError(t, err, false)
			if tc.unauthorized && !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("error = %v, want ErrUnauthorized", err)
			}
			if requests != 1 {
				t.Fatalf("bootstrap attempts = %d, want 1", requests)
			}
		})
	}
}

func TestNativeConcurrentBootstrapWaitRespectsCallerDeadline(t *testing.T) {
	c := New(&Options{Token: "browser-session-cookie", Cookies: map[string]string{"token_v2": "browser-session-cookie", "csrf_token": "fixture-csrf"}})
	c.minGap = time.Nanosecond
	started, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var mints atomic.Int32
	c.httpClient.Transport = nativeFixtureRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost && req.URL.Path == "/svc/shreddit/token" {
			if mints.Add(1) != 1 {
				t.Error("concurrent caller dispatched another bootstrap")
			} else {
				close(started)
			}
			<-release
			return nativeFixtureResponse(http.StatusOK, `{"token":"minted-access-token"}`), nil
		}
		if req.Method == http.MethodGet && req.URL.Path == "/api/v1/me" {
			return nativeFixtureResponse(http.StatusOK, `{"id":"self","name":"sender"}`), nil
		}
		t.Errorf("unexpected request: %s %s", req.Method, req.URL)
		return nil, errors.New("unexpected request")
	})
	leader := make(chan error, 1)
	go func() {
		_, err := c.SelfIdentityContext(context.Background())
		leader <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("bootstrap never reached transport")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := c.SelfIdentityContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller error = %v, want deadline exceeded", err)
	}
	close(release)
	select {
	case err := <-leader:
		if err != nil {
			t.Fatalf("bootstrap leader: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bootstrap leader did not finish")
	}
	if _, err := c.SelfIdentityContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mints.Load() != 1 {
		t.Fatalf("bootstrap attempts = %d, want 1", mints.Load())
	}
}

func TestNativeLegacyComposeRequiresAssociatedReceipt(t *testing.T) {
	for _, responseBody := range []string{
		`{}`,
		`{"json":{"errors":[],"data":{"things":[{"kind":"t4","data":{"id":"message","name":"t4_message","author":"sender","dest":"recipient","subject":"Approved subject","body":"Approved body"}}]}}}`,
		`{"json":{"errors":[],"data":{"things":[{"kind":"t4","data":{"id":"message","name":"t4_message","author":"sender","dest":"someoneelse","subject":"Approved subject","body":"Approved body"}}]}}}`,
	} {
		t.Run(responseBody, func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if response, ok := nativeFixtureRead(t, req, nil); ok {
					return response, nil
				}
				if req.Method != http.MethodPost || req.URL.Path != "/api/compose" {
					t.Fatalf("unexpected compose request: %s %s", req.Method, req.URL)
				}
				writes++
				if err := req.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if req.PostForm.Get("to") != "recipient" || req.PostForm.Get("subject") != "Approved subject" || req.PostForm.Get("text") != "Approved body" {
					t.Errorf("compose form = %v", req.PostForm)
				}
				return nativeFixtureResponse(http.StatusOK, responseBody), nil
			})
			err := c.Compose("recipient", "Approved subject", "Approved body")
			if strings.Contains(responseBody, `"dest":"recipient"`) {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				nativeFixtureWriteError(t, err, true)
			}
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeLegacyChatSendRejectsEmptyReceiptAndRedirectReplay(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "empty event", status: http.StatusOK, body: `{}`},
		{name: "redirect", status: http.StatusTemporaryRedirect, body: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodPut || !strings.HasPrefix(req.URL.Path, "/_matrix/client/r0/rooms/"+nativeTestRoom+"/send/m.room.message/") {
					t.Fatalf("unexpected legacy send: %s %s", req.Method, req.URL)
				}
				writes++
				response := nativeFixtureResponse(tc.status, tc.body)
				response.Header.Set("Location", "https://matrix.redditspace.com/replayed")
				return response, nil
			})
			event, err := c.ChatSend(nativeTestRoom, "Approved body")
			if event != "" {
				t.Fatalf("unproved event = %q", event)
			}
			nativeFixtureWriteError(t, err, true)
			if writes != 1 {
				t.Fatalf("write attempts = %d, want 1", writes)
			}
		})
	}
}

func TestNativeRecipientIdentityMustMatchRequestedAccount(t *testing.T) {
	for _, name := range []string{"Recipient", "someoneelse"} {
		t.Run(name, func(t *testing.T) {
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Host != "oauth.reddit.com" || req.URL.Path != "/user/recipient/about.json" || req.URL.Query().Get("raw_json") != "1" {
					t.Fatalf("unexpected identity read: %s %s", req.Method, req.URL)
				}
				return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]any{"data": map[string]any{"id": "recipient", "name": name}})), nil
			})
			identity, err := c.RecipientIdentityContext(context.Background(), "u/recipient")
			if name == "Recipient" {
				if err != nil || identity == nil || identity.Fullname != "t2_recipient" || identity.Username != name {
					t.Fatalf("identity = %+v, error = %v", identity, err)
				}
			} else if identity != nil || err == nil {
				t.Fatalf("unrelated identity = %+v, error = %v", identity, err)
			}
		})
	}
}

func TestNativePostingContextRequiresEveryAuthenticatedSource(t *testing.T) {
	sources := map[string]string{
		"/r/unit/about.json":                         `{"kind":"t5","data":{"id":"unit","name":"t5_unit","display_name":"unit","title":"Unit community","public_description":"Test community","submission_type":"any","subreddit_type":"public","over18":false,"can_submit":true,"user_is_banned":false}}`,
		"/r/unit/about/rules.json":                   `{"rules":[{"kind":"all","short_name":"Be civil","description":"No personal attacks","priority":1}],"site_rules":["No spam"]}`,
		"/r/unit/api/v1/subreddit/post_requirements": `{"title_text_min_length":8,"body_restriction_policy":"required","is_flair_required":true,"future_provider_requirement":{"keep":"raw evidence"}}`,
		"/r/unit/api/link_flair_v2":                  `[{"id":"flair-123","text":"Research","text_editable":true,"mod_only":false}]`,
	}
	failures := []string{""}
	for path := range sources {
		failures = append(failures, path)
	}
	for _, failure := range failures {
		name := failure
		if name == "" {
			name = "all sources"
		}
		t.Run(name, func(t *testing.T) {
			reads := map[string]int{}
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				body, exists := sources[req.URL.Path]
				if req.Method != http.MethodGet || req.URL.Host != "oauth.reddit.com" || !exists || req.Header.Get("Authorization") != "Bearer fixture-access-token" {
					t.Fatalf("unexpected posting context read: %s %s", req.Method, req.URL)
				}
				reads[req.URL.Path]++
				if req.URL.Path == failure {
					return nativeFixtureResponse(http.StatusForbidden, `{"error":403}`), nil
				}
				return nativeFixtureResponse(http.StatusOK, body), nil
			})
			posting, err := c.PostingContextContext(context.Background(), "unit")
			if failure != "" {
				if posting != nil || err == nil {
					t.Fatalf("partial posting context = %+v, error = %v", posting, err)
				}
				nativeFixtureWriteError(t, err, false)
				return
			}
			if err != nil || posting == nil {
				t.Fatalf("posting context = %+v, error = %v", posting, err)
			}
			for path := range sources {
				if reads[path] != 1 {
					t.Errorf("source %s read %d times", path, reads[path])
				}
			}
			if posting.Metadata.Fullname != "t5_unit" || posting.Metadata.CanSubmit == nil || !*posting.Metadata.CanSubmit || len(posting.Rules) != 1 || posting.Rules[0].ShortName != "Be civil" || !reflect.DeepEqual(posting.SiteRules, []string{"No spam"}) || posting.Requirements.TitleTextMinLength == nil || *posting.Requirements.TitleTextMinLength != 8 || !posting.Requirements.IsFlairRequired || len(posting.Flairs) != 1 || posting.Flairs[0].ID != "flair-123" || !strings.Contains(string(posting.Requirements.Raw), "future_provider_requirement") {
				t.Fatalf("posting source evidence was lost: %+v", posting)
			}
		})
	}
}

func TestNativeDirectRoomDiscoveryInspectsEveryRoomBeforeSelection(t *testing.T) {
	for _, failure := range []bool{true, false} {
		t.Run(map[bool]string{true: "unreadable room", false: "ambiguous rooms"}[failure], func(t *testing.T) {
			reads := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Host != "matrix.redditspace.com" {
					t.Fatalf("discovery made unexpected request: %s %s", req.Method, req.URL)
				}
				switch req.URL.Path {
				case "/_matrix/client/r0/account/whoami":
					return nativeFixtureResponse(http.StatusOK, nativeFixtureJSON(t, map[string]string{"user_id": nativeTestSelf})), nil
				case "/_matrix/client/r0/joined_rooms":
					return nativeFixtureResponse(http.StatusOK, `{"joined_rooms":["!z:reddit.com","!a:reddit.com"]}`), nil
				case "/_matrix/client/r0/rooms/!a:reddit.com/members", "/_matrix/client/r0/rooms/!z:reddit.com/members":
					reads++
					if failure && strings.Contains(req.URL.Path, "!z:") {
						return nativeFixtureResponse(http.StatusForbidden, `{"errcode":"M_FORBIDDEN"}`), nil
					}
					roomID := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/_matrix/client/r0/rooms/"), "/members")
					return nativeFixtureResponse(http.StatusOK, nativeFixtureMembersForRoom(t, roomID, map[string]string{nativeTestSelf: "join", nativeTestRecipient: "join"})), nil
				default:
					t.Fatalf("unexpected discovery endpoint: %s", req.URL)
					return nil, errors.New("unexpected read")
				}
			})
			room, err := c.DirectRoomContext(context.Background(), nativeTestSelf, nativeTestRecipient, "")
			if room != nil || err == nil || reads != 2 {
				t.Fatalf("room = %+v, error = %v, inspected rooms = %d", room, err, reads)
			}
			nativeFixtureWriteError(t, err, false)
		})
	}
}

func TestNativeThingInfoDistinguishesUnresolvedAndMissingResources(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		body          string
		code          string
		resourceError error
	}{
		{name: "empty object unresolved", status: http.StatusOK, body: `{}`, code: "INVALID_THING_RESPONSE"},
		{name: "missing children unresolved", status: http.StatusOK, body: `{"kind":"Listing","data":{}}`, code: "INVALID_THING_RESPONSE"},
		{name: "null children unresolved", status: http.StatusOK, body: `{"kind":"Listing","data":{"children":null}}`, code: "INVALID_THING_RESPONSE"},
		{name: "empty listing definitely missing", status: http.StatusOK, body: `{"kind":"Listing","data":{"children":[]}}`, code: "THING_NOT_FOUND", resourceError: ErrResourceNotFound},
		{name: "forbidden resource", status: http.StatusForbidden, body: `{"error":403}`, resourceError: ErrResourceDenied},
		{name: "missing resource", status: http.StatusNotFound, body: `{"error":404}`, resourceError: ErrResourceNotFound},
		{name: "forbidden resource in success body", status: http.StatusOK, body: `{"error":403}`, resourceError: ErrResourceDenied},
		{name: "missing resource in success body", status: http.StatusOK, body: `{"error":404}`, resourceError: ErrResourceNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			c := nativeFixtureClient(t, func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != "/api/info" || req.URL.Query().Get("id") != "t3_post" {
					t.Fatalf("unexpected thing read: %s %s", req.Method, req.URL)
				}
				reads++
				return nativeFixtureResponse(tc.status, tc.body), nil
			})
			thing, err := c.ThingInfoContext(context.Background(), "t3_post")
			if thing != nil || err == nil {
				t.Fatalf("thing = %+v, error = %v", thing, err)
			}
			writeErr := nativeFixtureWriteError(t, err, false)
			if tc.code != "" && writeErr.Code != tc.code {
				t.Fatalf("Code = %q, want %q", writeErr.Code, tc.code)
			}
			if errors.Is(err, ErrUnauthorized) {
				t.Fatalf("resource failure was classified as expired authentication: %v", err)
			}
			if tc.resourceError != nil {
				if !errors.Is(err, tc.resourceError) {
					t.Fatalf("error = %v, want %v", err, tc.resourceError)
				}
			} else if errors.Is(err, ErrResourceDenied) || errors.Is(err, ErrResourceNotFound) {
				t.Fatalf("unresolved response claimed a resource result: %v", err)
			}
			if reads != 1 {
				t.Fatalf("read attempts = %d, want 1", reads)
			}
		})
	}
}
