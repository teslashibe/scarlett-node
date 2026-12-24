package xloginruntime

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

//go:embed reddit.cjs
var redditScript string

// RedditBrowser has a private pipe to the verified Node runtime. Only this
// process sees the reply. A webview never receives browser session data.
type RedditBrowser struct {
	in      io.WriteCloser
	out     *bufio.Scanner
	done    chan struct{}
	close   sync.Once
	cmd     *exec.Cmd
	cleanup func()
}

func StartReddit(ctx context.Context, c Config, endpoint string) (*RedditBrowser, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrUnavailable
	}
	// SOCKS5 is converted by the node into a temporary loopback HTTP bridge.
	if u.Hostname() != "p.webshare.io" && u.Hostname() != "127.0.0.1" && !(u.Hostname() == "gate.decodo.com" && u.Port() == "7000") {
		return nil, ErrUnavailable
	}
	p := map[string]string{"server": "http://" + u.Host}
	if u.User != nil {
		p["username"] = u.User.Username()
		p["password"], _ = u.User.Password()
	}
	root := filepath.Join(c.ResourceDir, "x-login-runtime")
	if !filepath.IsAbs(c.ResourceDir) || Verify(root) != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	browser := c.BrowserPath
	if browser == "" {
		browser = defaultBrowser()
	}
	if info, e := os.Stat(browser); e != nil || !info.Mode().IsRegular() || !filepath.IsAbs(browser) {
		return nil, ErrUnavailable
	}
	// Only embedded, non-secret code in argv. Browser and proxy settings are on stdin.
	cmd := exec.Command(filepath.Join(root, nodeName()), "-e", redditScript)
	cmd.Dir = filepath.Join(root, "social-login")
	cmd.Env = []string{"NODE_ENV=production"}
	for _, key := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "DISPLAY", "HOME", "USERPROFILE"} {
		if v := os.Getenv(key); v != "" {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	configureProcess(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, ErrUnavailable
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, ErrUnavailable
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, ErrUnavailable
	}
	cleanup, err := containProcess(cmd)
	if err != nil {
		killProcess(cmd)
		_ = cmd.Wait()
		return nil, ErrUnavailable
	}
	b := &RedditBrowser{in: in, out: bufio.NewScanner(out), cmd: cmd, cleanup: cleanup, done: make(chan struct{})}
	b.out.Buffer(make([]byte, 4096), 65536)
	go func() {
		select {
		case <-ctx.Done():
			b.Close()
		case <-b.done:
		}
	}()
	if err = json.NewEncoder(in).Encode(map[string]any{"action": "open", "browser": browser, "proxy": p}); err == nil && b.out.Scan() {
		var reply struct{ Status string }
		if json.Unmarshal(b.out.Bytes(), &reply) == nil && reply.Status == "pending" {
			return b, nil
		}
	}
	b.Close()
	return nil, ErrUnavailable
}

// Finish is called only after the user explicitly confirms sign-in.
func (b *RedditBrowser) Finish() (map[string]string, error) {
	if _, err := io.WriteString(b.in, "{\"action\":\"finish\"}\n"); err != nil || !b.out.Scan() {
		return nil, ErrUnavailable
	}
	raw := b.out.Bytes()
	defer clear(raw)
	var r struct {
		Status  string
		Cookies map[string]string
	}
	if json.Unmarshal(raw, &r) != nil {
		return nil, ErrUnavailable
	}
	if r.Status == "pending" {
		return nil, nil
	}
	if r.Status != "complete" || len(r.Cookies) != 3 || r.Cookies["token_v2"] == "" || r.Cookies["reddit_session"] == "" || r.Cookies["csrf_token"] == "" {
		return nil, ErrUnavailable
	}
	return r.Cookies, nil
}

func (b *RedditBrowser) Close() {
	b.close.Do(func() {
		_ = b.in.Close()
		timeout := time.AfterFunc(5*time.Second, func() { killProcess(b.cmd) })
		_ = b.cmd.Wait()
		timeout.Stop()
		b.cleanup()
		close(b.done)
	})
}
