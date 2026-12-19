package reddit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var nativeFullname = regexp.MustCompile(`^t[1235]_[a-z0-9]+$`)
var nativeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
var cooldownText = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*(second|minute|hour)s?`)
var nativeErrorCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)

func inputError(code string) error { return &WriteError{Code: code} }
func receiptError(code string, cause error) error {
	return &WriteError{Code: code, Uncertain: true, Cause: cause}
}

// EnsureAccessTokenContext exchanges a browser session for an access token when
// Options.Token is the token_v2 cookie. Already minted OAuth tokens are retained.
// This auth operation creates no content and never retries a content write.
func (c *Client) EnsureAccessTokenContext(ctx context.Context) error {
	// Concurrent callers wait on the in-flight mint with their own deadline.
	for {
		c.nativeMintMu.Lock()
		waiting := c.nativeMintWait
		if waiting == nil {
			c.nativeMintWait = make(chan struct{})
			c.nativeMintMu.Unlock()
			break
		}
		c.nativeMintMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waiting:
		}
	}
	defer func() {
		c.nativeMintMu.Lock()
		close(c.nativeMintWait)
		c.nativeMintWait = nil
		c.nativeMintMu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	c.nativeTokenMu.RLock()
	ready := c.nativeToken != ""
	c.nativeTokenMu.RUnlock()
	if ready {
		return nil
	}
	if c.token != "" && c.token != c.authCookies["token_v2"] {
		return nil
	}
	if c.cookieHeader == "" || c.authCookies["csrf_token"] == "" {
		return &WriteError{Code: "SESSION_ACCESS_TOKEN_REQUIRED", Cause: ErrUnauthorized}
	}
	payload, _ := json.Marshal(map[string]string{"csrf_token": c.authCookies["csrf_token"]})
	body, err := c.nativeRequest(ctx, http.MethodPost, wwwBaseURL+"/svc/shreddit/token", payload, "application/json", false)
	if err != nil {
		return err
	}
	var result struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(body, &result) != nil || strings.TrimSpace(result.Token) == "" {
		return &WriteError{Code: "INVALID_ACCESS_TOKEN_RESPONSE", Cause: ErrUnauthorized}
	}
	c.nativeTokenMu.Lock()
	c.nativeToken = result.Token
	c.nativeTokenMu.Unlock()
	return nil
}

// nativeRequest issues exactly one HTTP request and disables redirect replay.
// Response bodies are not included in errors because they may contain content.
func (c *Client) nativeRequest(ctx context.Context, method, rawURL string, payload []byte, contentType string, unsafe bool) ([]byte, error) {
	if err := c.waitForGap(ctx); err != nil {
		return nil, &WriteError{Code: "CANCELED_BEFORE_DISPATCH", Cause: err}
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(payload))
	if err != nil {
		return nil, &WriteError{Code: "INVALID_REQUEST", Cause: err}
	}
	// Without GetBody net/http cannot replay this body on a 307/308 redirect.
	req.GetBody = nil
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	token := c.token
	c.nativeTokenMu.RLock()
	if c.nativeToken != "" {
		token = c.nativeToken
	}
	c.nativeTokenMu.RUnlock()
	if token != "" && !(req.URL.Host == "www.reddit.com" && req.URL.Path == "/svc/shreddit/token") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if req.URL.Host == "oauth.reddit.com" || req.URL.Host == "www.reddit.com" {
		if c.cookieHeader != "" {
			req.Header.Set("Cookie", c.cookieHeader)
		}
		req.Header.Set("Origin", wwwBaseURL)
		req.Header.Set("Referer", wwwBaseURL+"/")
		setChromeClientHints(req.Header, c.userAgent)
	}
	hc := *c.httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, &WriteError{Code: "TRANSPORT_FAILURE", Uncertain: unsafe, Cause: err}
	}
	defer resp.Body.Close()
	c.updateRateLimit(resp.Header)
	limited := io.LimitReader(resp.Body, 8<<20+1)
	body, readErr := io.ReadAll(limited)
	if readErr != nil || len(body) > 8<<20 {
		if resp.StatusCode == http.StatusTooManyRequests {
			return nil, &WriteError{Code: "RATE_LIMITED", Status: resp.StatusCode, RetryAt: c.noteNativeCooldown(resp.Header, 0, 0, ""), Cause: ErrRateLimited}
		}
		var cause error = readErr
		if resp.StatusCode == http.StatusUnauthorized {
			cause = ErrUnauthorized
		}
		if resp.StatusCode == http.StatusForbidden {
			cause = ErrResourceDenied
		}
		if resp.StatusCode == http.StatusNotFound {
			cause = ErrResourceNotFound
		}
		definite := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout
		return nil, &WriteError{Code: "UNREADABLE_RESPONSE", Status: resp.StatusCode, Uncertain: unsafe && !definite, Cause: cause}
	}
	var failure struct {
		Error        json.RawMessage `json:"error"`
		ErrorCode    string          `json:"errcode"`
		RetryAfterMS int64           `json:"retry_after_ms"`
		RetryAfter   float64         `json:"retry_after"`
		EventID      string          `json:"event_id"`
		RoomID       string          `json:"room_id"`
		JSON         struct {
			Errors [][]json.RawMessage        `json:"errors"`
			Data   map[string]json.RawMessage `json:"data"`
		} `json:"json"`
	}
	parsed := json.Unmarshal(body, &failure) == nil
	status := resp.StatusCode
	code := "HTTP_REJECTION"
	if parsed && failure.ErrorCode != "" {
		if nativeErrorCode.MatchString(failure.ErrorCode) {
			code = failure.ErrorCode
		} else {
			code = "INVALID_PROVIDER_ERROR_CODE"
		}
	}
	var cause error
	if status == 401 || parsed && string(failure.Error) == "401" || code == "M_UNKNOWN_TOKEN" || code == "M_MISSING_TOKEN" {
		cause = ErrUnauthorized
	}
	if status == 403 || parsed && string(failure.Error) == "403" {
		cause = ErrResourceDenied
	}
	if status == 404 || parsed && string(failure.Error) == "404" {
		cause = ErrResourceNotFound
	}
	if unsafe && parsed && (len(failure.JSON.Errors) > 0 || failure.ErrorCode != "" || len(failure.Error) > 0 && string(failure.Error) != "null" && string(failure.Error) != "0") && nativeResponseHasReceipt(failure.EventID, failure.RoomID, failure.JSON.Data) {
		return nil, &WriteError{Code: "CONTRADICTORY_WRITE_RESPONSE", Status: status, Uncertain: true}
	}
	if parsed && len(failure.JSON.Errors) > 0 {
		code = "APPLICATION_REJECTION"
		var message string
		if len(failure.JSON.Errors[0]) == 0 || json.Unmarshal(failure.JSON.Errors[0][0], &code) != nil || !nativeErrorCode.MatchString(code) {
			return nil, &WriteError{Code: "INVALID_APPLICATION_REJECTION", Status: status, Uncertain: unsafe}
		}
		if len(failure.JSON.Errors[0]) > 1 {
			_ = json.Unmarshal(failure.JSON.Errors[0][1], &message)
		}
		if code == "RATELIMIT" || code == "QUOTA_FILLED" {
			until := c.noteNativeCooldown(resp.Header, failure.RetryAfterMS, failure.RetryAfter, message)
			return nil, &WriteError{Code: code, Status: status, RetryAt: until, Cause: ErrRateLimited}
		}
		if code == "USER_REQUIRED" || code == "INVALID_TOKEN" || code == "BAD_TOKEN" || code == "BAD_CSRF_TOKEN" {
			cause = ErrUnauthorized
		}
		return nil, &WriteError{Code: code, Status: status, Cause: cause}
	}
	if status == 429 || code == "M_LIMIT_EXCEEDED" || parsed && string(failure.Error) == "429" {
		until := c.noteNativeCooldown(resp.Header, failure.RetryAfterMS, failure.RetryAfter, "")
		return nil, &WriteError{Code: "RATE_LIMITED", Status: status, RetryAt: until, Cause: ErrRateLimited}
	}
	if status < 200 || status >= 300 || parsed && len(failure.Error) > 0 && string(failure.Error) != "null" && string(failure.Error) != "0" || parsed && failure.ErrorCode != "" {
		bodyStatus, _ := strconv.Atoi(string(failure.Error))
		knownRejection := status >= 400 && status < 500 && status != 408
		if status >= 200 && status < 300 {
			switch bodyStatus {
			case 400, 401, 403, 404, 409, 422, 429:
				knownRejection = true
			}
			switch code {
			case "M_FORBIDDEN", "M_UNKNOWN_TOKEN", "M_MISSING_TOKEN", "M_LIMIT_EXCEEDED", "M_BAD_JSON", "M_NOT_JSON", "M_INVALID_PARAM", "M_MISSING_PARAM", "M_NOT_FOUND", "M_UNAUTHORIZED", "M_USER_IN_USE", "M_RESOURCE_LIMIT_EXCEEDED":
				knownRejection = true
			}
		}
		return nil, &WriteError{Code: code, Status: status, Uncertain: unsafe && !knownRejection, Cause: cause}
	}
	if !json.Valid(body) {
		return nil, &WriteError{Code: "INVALID_JSON_RESPONSE", Status: status, Uncertain: unsafe}
	}
	return body, nil
}

func nativeResponseHasReceipt(eventID, roomID string, data map[string]json.RawMessage) bool {
	if eventID != "" || roomID != "" {
		return true
	}
	for _, key := range []string{"id", "name", "url"} {
		value := strings.TrimSpace(string(data[key]))
		if value != "" && value != "null" && value != `""` {
			return true
		}
	}
	things := strings.TrimSpace(string(data["things"]))
	if things == "" || things == "null" {
		return false
	}
	var receipts []json.RawMessage
	if json.Unmarshal([]byte(things), &receipts) != nil {
		return true
	}
	return len(receipts) > 0
}

func (c *Client) noteNativeCooldown(headers http.Header, ms int64, seconds float64, message string) time.Time {
	wait := parseRetryAfter(headers.Get("Retry-After"), 0)
	if ms > 0 && time.Duration(ms)*time.Millisecond > wait {
		wait = time.Duration(ms) * time.Millisecond
	}
	if seconds > 0 && time.Duration(seconds*float64(time.Second)) > wait {
		wait = time.Duration(seconds * float64(time.Second))
	}
	for _, match := range cooldownText.FindAllStringSubmatch(message, -1) {
		n, _ := strconv.ParseFloat(match[1], 64)
		unit := time.Second
		switch strings.ToLower(match[2]) {
		case "minute":
			unit = time.Minute
		case "hour":
			unit = time.Hour
		}
		if d := time.Duration(n * float64(unit)); d > wait {
			wait = d
		}
	}
	if wait <= 0 {
		wait = time.Minute
	}
	until := time.Now().Add(wait).UTC()
	c.rlMu.Lock()
	c.rlState.Remaining = 0
	c.rlState.RetryAfter = wait
	if c.rlState.Reset.Before(until) {
		c.rlState.Reset = until
	}
	c.rlMu.Unlock()
	return until
}

func (c *Client) nativeOAuthJSON(ctx context.Context, path string, v any) error {
	if err := c.EnsureAccessTokenContext(ctx); err != nil {
		return err
	}
	body, err := c.nativeRequest(ctx, http.MethodGet, oauthBaseURL+path, nil, "", false)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(body, v); err != nil {
		return &WriteError{Code: "INVALID_READ_RESPONSE", Cause: err}
	}
	return nil
}

func (c *Client) nativeMatrixJSON(ctx context.Context, path string, v any) error {
	if err := c.EnsureAccessTokenContext(ctx); err != nil {
		return err
	}
	body, err := c.nativeRequest(ctx, http.MethodGet, matrixBaseURL+path, nil, "", false)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(body, v); err != nil {
		return &WriteError{Code: "INVALID_READ_RESPONSE", Cause: err}
	}
	return nil
}

func (c *Client) nativeFormWrite(ctx context.Context, path string, form url.Values) ([]byte, error) {
	if err := c.EnsureAccessTokenContext(ctx); err != nil {
		return nil, err
	}
	return c.nativeRequest(ctx, http.MethodPost, oauthBaseURL+path, []byte(form.Encode()), "application/x-www-form-urlencoded", true)
}

func (c *Client) nativeMatrixWrite(ctx context.Context, method, path string, payload any) ([]byte, error) {
	if err := c.EnsureAccessTokenContext(ctx); err != nil {
		return nil, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, &WriteError{Code: "INVALID_REQUEST", Cause: err}
	}
	return c.nativeRequest(ctx, method, matrixBaseURL+path, body, "application/json", true)
}

func definiteReadError(err error) error {
	var write *WriteError
	if errors.As(err, &write) {
		copy := *write
		copy.Uncertain = false
		return &copy
	}
	return &WriteError{Code: "PREFLIGHT_FAILED", Cause: err}
}
