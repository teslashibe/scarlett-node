package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

// fakeWebProver stands in for `scarlett-prover relay-web`. It checks the hop
// input the worker built, logs it for the test and answers as the verifier
// would through OUTCOME: final, or a redirect to the next hop URL.
func fakeWebProver(mode string) {
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		fakeWebDaemon(mode)
	}
	var in webHopInput
	data := fakeRelayWebInput(&in)
	if len(os.Args) != 2 || os.Args[1] != "relay-web" || in.Verifier != "verifier:7047" || len(in.Token) != 64 || in.Port != 443 || len(in.Payload) == 0 || in.TimeoutMS < 1000 || in.TimeoutMS > 280000 {
		fmt.Fprintln(os.Stderr, "bad relay-web input")
		os.Exit(2)
	}
	if ip, err := netip.ParseAddr(in.IP); err != nil || ip.Zone() != "" {
		fmt.Fprintln(os.Stderr, "relay-web input without an IP literal")
		os.Exit(2)
	}
	if log := os.Getenv("SCARLETT_FAKE_WEB_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err == nil {
			f.Write(append(bytes.TrimSpace(data), '\n'))
			f.Close()
		}
	}
	var payload struct {
		MaxRedirects int `json:"max_redirects"`
	}
	_ = json.Unmarshal(in.Payload, &payload)
	fail := func(class string) {
		fmt.Fprintln(os.Stderr, `SCARLETT_DIAGNOSTICS={"version":1,"duration_ms":4,"outcome":"error","spans":[{"phase":"x_tcp_connect","start_ms":0,"duration_ms":4,"outcome":"error"}]}`)
		fmt.Fprintln(os.Stderr, "Error: synthetic relay-web failure")
		fmt.Fprintln(os.Stderr, webErrorPrefix+class)
		os.Exit(1)
	}
	summary := map[string]any{"status": "proof_sent", "verifier_sent_bytes": 900 + in.Hop, "verifier_received_bytes": 4000, "verifier_transport_layer": "tcp_payload", "hop": in.Hop, "status_code": 200, "final": true, "target_sent_bytes": 300, "target_received_bytes": 4000, "duration_ms": 12, "diagnostics": json.RawMessage(`{"version":1,"duration_ms":10,"outcome":"success","spans":[{"phase":"x_tcp_connect","start_ms":0,"duration_ms":3,"outcome":"success"}]}`)}
	redirect := func(next string) {
		summary["status_code"], summary["final"], summary["next_url"] = 301, false, next
	}
	switch mode {
	case "web-final":
	case "web-chain":
		// example.com -> www.example.com/a -> cdn.example.net/b (final)
		switch in.Hop {
		case 0:
			redirect("https://www.example.com/a")
		case 1:
			redirect("https://cdn.example.net/b")
		}
	case "web-loop":
		// The verifier makes the last allowed hop final.
		if in.Hop < payload.MaxRedirects {
			redirect(fmt.Sprintf("https://www.example.com/%d", in.Hop+1))
		}
	case "web-liar":
		// Claims another hop past the payload's redirect limit.
		redirect(fmt.Sprintf("https://www.example.com/%d", in.Hop+1))
	case "web-later-fails":
		if in.Hop > 0 {
			fail("fetch_failed")
		}
		redirect("https://www.example.com/")
	case "web-later-misuse":
		if in.Hop > 0 {
			fmt.Fprintln(os.Stderr, "Error: "+relayMisuseMarker)
			os.Exit(1)
		}
		redirect("https://www.example.com/")
	case "web-busy":
		// The verifier is at its web session limit for the first two tries.
		if raw, _ := os.ReadFile(os.Getenv("SCARLETT_FAKE_WEB_LOG")); bytes.Count(raw, []byte("\n")) < 3 {
			fail("verifier_busy")
		}
	case "web-busy-always":
		fail("verifier_busy")
	case "web-too-large":
		fail("page_too_large")
	case "web-later-too-large":
		if in.Hop > 0 {
			fail("page_too_large")
		}
		redirect("https://www.example.com/")
	case "web-connect":
		fail("connect_failed")
	case "web-proxy":
		fail("proxy_failed")
	case "web-fetch":
		fail("fetch_failed")
	case "web-unclassified":
		fmt.Fprintln(os.Stderr, "Error: something else")
		os.Exit(1)
	case "web-misuse":
		fmt.Fprintln(os.Stderr, "Error: "+relayMisuseMarker)
		os.Exit(1)
	case "web-unopened":
		fmt.Fprintln(os.Stderr, "Error: "+relayUnopenedMarker+": it ended the hop first (session_timeout)")
		os.Exit(1)
	case "web-later-unopened":
		if in.Hop > 0 {
			fmt.Fprintln(os.Stderr, "Error: "+relayUnopenedMarker+": the verifier connection ended first")
			os.Exit(1)
		}
		redirect("https://www.example.com/")
	case "web-sleep":
		time.Sleep(time.Minute)
	case "web-big":
		summary["padding"] = strings.Repeat("a", maxWebStdout)
	case "web-wronghop":
		summary["hop"] = in.Hop + 1
	case "web-insecure-next":
		redirect("http://www.example.com/")
	case "web-float":
		summary["status_code"] = 200.5
	}
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
	os.Exit(0)
}

func webFixtureLease(t *testing.T) coordinator.Lease {
	t.Helper()
	raw, err := os.ReadFile("../../api/fixtures/lease-web.json")
	if err != nil {
		t.Fatal(err)
	}
	var l coordinator.Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	l.LeaseDeadline = time.Now().Add(298 * time.Second)
	l.SettlementDeadline = l.LeaseDeadline
	return l
}

func webConfig() config.Config {
	return config.Config{Executor: config.ExecutorServices, Services: []string{"web"}, Verifier: "verifier:7047", Prover: os.Args[0], Profile: "standard", MaxInputBytes: 32768, MaxOutputTokens: 2048, WebConcurrency: 4, InferenceTimeout: 5 * time.Second}
}

// webLease rebuilds lease terms around a different payload and request URL,
// keeping the digests consistent so only the intended rule is under test.
func webLease(t *testing.T, mutate func(*webPlan)) coordinator.Lease {
	t.Helper()
	l := webFixtureLease(t)
	plan, ok := decodeWebPlan(l.WebPayload)
	if !ok {
		t.Fatal("fixture payload refused")
	}
	mutate(&plan)
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	l.WebPayload = raw
	l.WebRequest = &coordinator.WebRequest{Operation: "scrape", URL: plan.URL}
	request, _ := json.Marshal(l.WebRequest)
	l.InputSHA256 = SHA(string(request))
	return l
}

func TestValidateWebLease(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	c := webConfig()
	l := webFixtureLease(t)
	plan, deadline, code := validateWebLease(c, l)
	if code != "" || plan.URL != "https://example.com/" || plan.MaxRedirects != 5 || len(plan.Headers) != 3 || !bytes.Equal(plan.raw, l.WebPayload) {
		t.Fatal("fixture lease refused", code)
	}
	if want := l.LeaseDeadline.Add(-webReportMargin); !deadline.Equal(want) {
		t.Fatal("report margin not kept", deadline, want)
	}
	if limit := ProofSampleLimit(c, l); limit != 6 {
		t.Fatal("proof sample limit", limit)
	}
	setPayload := func(l *coordinator.Lease, payload string) { l.WebPayload = json.RawMessage(payload) }
	a2 := string(l.WebPayload)
	for name, mutate := range map[string]func(*coordinator.Lease){
		"input digest": func(l *coordinator.Lease) { l.InputSHA256 = strings.Repeat("0", 64) },
		"url mismatch": func(l *coordinator.Lease) {
			setPayload(l, strings.Replace(a2, "https://example.com/", "https://example.org/", 1))
		},
		"http url": func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.URL = "http://example.com/" }) },
		"unknown payload field": func(l *coordinator.Lease) {
			setPayload(l, strings.Replace(a2, `"type":"web.fetch"`, `"type":"web.fetch","cookie":"a"`, 1))
		},
		"duplicate key": func(l *coordinator.Lease) {
			setPayload(l, strings.Replace(a2, `"type":"web.fetch"`, `"type":"web.fetch","type":"web.fetch"`, 1))
		},
		"float": func(l *coordinator.Lease) {
			setPayload(l, strings.Replace(a2, `"max_redirects":5`, `"max_redirects":5.0`, 1))
		},
		"missing headers": func(l *coordinator.Lease) { setPayload(l, strings.Replace(a2, `,"headers":[`, `,"x":[`, 1)) },
		"null headers": func(l *coordinator.Lease) {
			setPayload(l, a2[:strings.Index(a2, `"headers"`)]+`"headers":null}`)
		},
		"missing max_redirects": func(l *coordinator.Lease) { setPayload(l, strings.Replace(a2, `"max_redirects":5,`, ``, 1)) },
		"header not allowlisted": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.Headers[0].Name = "cookie" })
		},
		"header out of order": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.Headers[0], p.Headers[1] = p.Headers[1], p.Headers[0] })
		},
		"header repeated": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.Headers[1] = p.Headers[0] })
		},
		"header value control": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.Headers[0].Value = "a\r\nCookie: b" })
		},
		"header value space": func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.Headers[0].Value = " a" }) },
		"header value long": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.Headers[0].Value = strings.Repeat("a", 513) })
		},
		"max_redirects 6":  func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.MaxRedirects = 6 }) },
		"max_redirects -1": func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.MaxRedirects = -1 }) },
		"response bytes 0": func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.MaxResponseBytes = 0 }) },
		"response bytes large": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.MaxResponseBytes = coordinator.PageMax + 1 })
		},
		"response bytes small": func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.MaxResponseBytes = 10 << 20 }) },
		"proof mode":           func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.ProofMode = "mpc" }) },
		"proof policy":         func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.ProofPolicy = "x-relay-v1" }) },
		"payload type":         func(l *coordinator.Lease) { *l = webLease(t, func(p *webPlan) { p.Type = "x.read" }) },
		"missing token":        func(l *coordinator.Lease) { l.VerifierToken = "" },
		"short token":          func(l *coordinator.Lease) { l.VerifierToken = "ab" },
		"codex payload":        func(l *coordinator.Lease) { l.CodexPayload = json.RawMessage(`{}`) },
		"x request":            func(l *coordinator.Lease) { l.XRequest = &coordinator.XRequest{Operation: "post", PostID: "1"} },
		"x payload":            func(l *coordinator.Lease) { l.XPayload = json.RawMessage(`{}`) },
		"model":                func(l *coordinator.Lease) { l.ModelID = "gpt-5.5" },
		"tokens":               func(l *coordinator.Lease) { l.MaxOutputTokens = 1 },
		"operation": func(l *coordinator.Lease) {
			l.WebRequest = &coordinator.WebRequest{Operation: "crawl", URL: "https://example.com/"}
		},
		"no request": func(l *coordinator.Lease) { l.WebRequest = nil },
		"service":    func(l *coordinator.Lease) { l.ServiceType = "x_read" },
		"profile":    func(l *coordinator.Lease) { l.Profile = "other" },
		"oversized request": func(l *coordinator.Lease) {
			*l = webLease(t, func(p *webPlan) { p.URL = "https://example.com/" + strings.Repeat("a", 2000) })
		},
	} {
		m := webFixtureLease(t)
		mutate(&m)
		cc := c
		if name == "oversized request" {
			cc.MaxInputBytes = 1024
		}
		if _, _, code := validateWebLease(cc, m); code != "invalid_lease" {
			t.Errorf("%s: code %q, want invalid_lease", name, code)
		}
	}
	// Well-formed terms naming a page the node refuses to fetch.
	for _, url := range []string{"https://Example.com/", "https://x.com/", "https://www.twitter.com/a", "https://printer.local/", "https://10.0.0.1/", "https://example.com:8443/", "https://user@example.com/"} {
		m := webLease(t, func(p *webPlan) { p.URL = url })
		if _, _, code := validateWebLease(c, m); code != "web_egress_denied" {
			t.Errorf("%s: code %q, want web_egress_denied", url, code)
		}
		if run := runWeb(t, "web-final", m, c, publicAnswers); run.code != "web_egress_denied" || len(run.asked) != 0 || len(run.inputs) != 0 {
			t.Errorf("%s: run %q, asked %v", url, run.code, run.asked)
		}
	}
	expired := webFixtureLease(t)
	expired.LeaseDeadline = time.Now().Add(webReportMargin - time.Second)
	if _, _, code := validateWebLease(c, expired); code != "expired" {
		t.Fatal("lease inside the report margin ran", code)
	}
	HaltRelay("test")
	if _, _, code := validateWebLease(c, l); code != "invalid_lease" || WebOfferServable(c, l, nil) {
		t.Fatal("halted relay still serves web")
	}
}

func TestWebOfferServable(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	c := webConfig()
	l := webFixtureLease(t)
	if !WebOfferServable(c, l, nil) {
		t.Fatal("fixture offer refused")
	}
	for _, payload := range []string{"", "{", `{"proof_mode":"mpc","proof_policy":"web-relay-v1"}`, `{"proof_mode":"relay","proof_policy":"x-relay-v1"}`, `{"proof_mode":"relay"}`, `{"proof_mode":"relay","proof_policy":"web-browser-v1"}`} {
		m := l
		m.WebPayload = json.RawMessage(payload)
		if WebOfferServable(c, m, nil) {
			t.Fatalf("payload %q servable", payload)
		}
	}
}

// fakeResolver answers from a fixed table and records every host asked.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	asked   []string
}

func (r *fakeResolver) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, host)
	if addrs, ok := r.answers[host]; ok {
		return addrs, nil
	}
	return nil, errors.New("synthetic NXDOMAIN")
}

func addrs(values ...string) []netip.Addr {
	out := []netip.Addr{}
	for _, v := range values {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

// staticEgress is a guard with no NAT64 prefix and no local address.
func staticEgress() *WebEgress { return NewWebEgressWith(nil, nil) }

type webRun struct {
	code   string
	report WebReport
	inputs []webHopInput
	asked  []string
}

func runWeb(t *testing.T, mode string, l coordinator.Lease, c config.Config, answers map[string][]netip.Addr) webRun {
	t.Helper()
	log := filepath.Join(t.TempDir(), "relay-web.log")
	t.Setenv("SCARLETT_FAKE_PROVER", mode)
	t.Setenv("SCARLETT_FAKE_WEB_LOG", log)
	r := &fakeResolver{answers: answers}
	report := Web{Config: c, Resolver: r.resolve, Egress: staticEgress(), busyWait: func(int) time.Duration { return 10 * time.Millisecond }}.Report(context.Background(), l)
	run := webRun{code: report.Code, report: report, asked: r.asked}
	raw, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var in webHopInput
		if err := json.Unmarshal(line, &in); err != nil {
			t.Fatal(err)
		}
		run.inputs = append(run.inputs, in)
	}
	return run
}

var publicAnswers = map[string][]netip.Addr{
	"example.com":     addrs("2606:2800:21f:cb07:6820:80da:af6b:8b2c", "93.184.215.14"),
	"www.example.com": addrs("2606:2800:21f:cb07:6820:80da:af6b:8b2c"),
	"cdn.example.net": addrs("::ffff:151.101.1.57", "151.101.65.57"),
}

func TestWebRunHops(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	c := webConfig()
	t.Run("single final hop", func(t *testing.T) {
		run := runWeb(t, "web-final", webFixtureLease(t), c, publicAnswers)
		if run.code != "" || len(run.inputs) != 1 {
			t.Fatal(run.code, len(run.inputs))
		}
		in := run.inputs[0]
		// The checked IPv4 address, never a hostname-only dial.
		if in.IP != "93.184.215.14" || in.Port != 443 || in.URL != "https://example.com/" || in.Hop != 0 || in.Proxy != nil || !bytes.Equal(in.Payload, webFixtureLease(t).WebPayload) || in.Token != strings.Repeat("ab", 32) || in.TimeoutMS != 280000 {
			t.Fatalf("unexpected hop input %+v", in)
		}
	})
	t.Run("redirect chain", func(t *testing.T) {
		run := runWeb(t, "web-chain", webFixtureLease(t), c, publicAnswers)
		if run.code != "" || len(run.inputs) != 3 {
			t.Fatal(run.code, len(run.inputs))
		}
		if strings.Join(run.asked, ",") != "example.com,www.example.com,cdn.example.net" {
			t.Fatal("each hop must resolve its own host", run.asked)
		}
		want := []struct{ url, ip string }{{"https://example.com/", "93.184.215.14"}, {"https://www.example.com/a", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}, {"https://cdn.example.net/b", "151.101.1.57"}}
		for i, in := range run.inputs {
			if in.Hop != i || in.URL != want[i].url || in.IP != want[i].ip {
				t.Fatalf("hop %d: %+v", i, in)
			}
		}
	})
	t.Run("redirect limit", func(t *testing.T) {
		run := runWeb(t, "web-loop", webFixtureLease(t), c, publicAnswers)
		if run.code != "" || len(run.inputs) != 6 {
			t.Fatal(run.code, len(run.inputs))
		}
		limited := webLease(t, func(p *webPlan) { p.MaxRedirects = 0 })
		if run = runWeb(t, "web-liar", limited, c, publicAnswers); run.code != "web_fetch_failed" || len(run.inputs) != 1 {
			t.Fatal("hop-0 helper claiming a redirect past the limit", run.code, len(run.inputs))
		}
		if run = runWeb(t, "web-liar", webFixtureLease(t), c, publicAnswers); run.code != "" || len(run.inputs) != 6 {
			t.Fatal("later helper claiming a redirect past the limit", run.code, len(run.inputs))
		}
	})
	t.Run("later hop DNS failure is proven", func(t *testing.T) {
		answers := map[string][]netip.Addr{"example.com": publicAnswers["example.com"]}
		run := runWeb(t, "web-chain", webFixtureLease(t), c, answers)
		if run.code != "" || len(run.inputs) != 1 || len(run.asked) != 2 {
			t.Fatal(run.code, len(run.inputs), run.asked)
		}
	})
	t.Run("later hop egress denial is proven", func(t *testing.T) {
		answers := map[string][]netip.Addr{"example.com": publicAnswers["example.com"], "www.example.com": addrs("192.168.1.1")}
		if run := runWeb(t, "web-chain", webFixtureLease(t), c, answers); run.code != "" || len(run.inputs) != 1 {
			t.Fatal(run.code, len(run.inputs))
		}
	})
	t.Run("later hop helper failure is proven", func(t *testing.T) {
		if run := runWeb(t, "web-later-fails", webFixtureLease(t), c, publicAnswers); run.code != "" || len(run.inputs) != 2 {
			t.Fatal(run.code, len(run.inputs))
		}
	})
	t.Run("insecure next URL from the helper ends the chain", func(t *testing.T) {
		if run := runWeb(t, "web-insecure-next", webFixtureLease(t), c, publicAnswers); run.code != "web_fetch_failed" || len(run.inputs) != 1 {
			t.Fatal(run.code, len(run.inputs))
		}
	})
	for _, tc := range []struct {
		name, mode, code string
		answers          map[string][]netip.Addr
	}{
		{"dns failure", "web-final", "web_dns_failed", map[string][]netip.Addr{}},
		{"no addresses", "web-final", "web_dns_failed", map[string][]netip.Addr{"example.com": {}}},
		{"private address", "web-final", "web_egress_denied", map[string][]netip.Addr{"example.com": addrs("10.1.2.3")}},
		{"mixed public and private", "web-final", "web_egress_denied", map[string][]netip.Addr{"example.com": addrs("93.184.215.14", "127.0.0.1")}},
		{"connect", "web-connect", "web_connect_failed", publicAnswers},
		{"proxy", "web-proxy", "web_proxy_failed", publicAnswers},
		{"fetch", "web-fetch", "web_fetch_failed", publicAnswers},
		{"unclassified", "web-unclassified", "web_fetch_failed", publicAnswers},
		{"stdout over the cap", "web-big", "web_fetch_failed", publicAnswers},
		{"wrong hop", "web-wronghop", "web_fetch_failed", publicAnswers},
		{"float in summary", "web-float", "web_fetch_failed", publicAnswers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runWeb(t, tc.mode, webFixtureLease(t), c, tc.answers)
			if run.code != tc.code {
				t.Fatalf("code %q, want %q", run.code, tc.code)
			}
			if (tc.code == "web_dns_failed" || tc.code == "web_egress_denied") && len(run.inputs) != 0 {
				t.Fatal("helper ran for a refused hop")
			}
		})
	}
	t.Run("missing helper", func(t *testing.T) {
		missing := c
		missing.Prover = filepath.Join(t.TempDir(), "no-such-helper")
		if run := runWeb(t, "web-final", webFixtureLease(t), missing, publicAnswers); run.code != "prover_error" {
			t.Fatal(run.code)
		}
	})
	t.Run("non-canonical hop", func(t *testing.T) {
		r := &fakeResolver{answers: publicAnswers}
		out := Web{Config: c, Resolver: r.resolve, Egress: staticEgress()}.hop(context.Background(), webPlan{}, "", 0, "https://Example.com/", r.resolve, staticEgress(), nil)
		if out.code != "web_egress_denied" || len(r.asked) != 0 {
			t.Fatal("non-canonical hop URL resolved", out.code)
		}
	})
}

func TestWebRunMisuseHaltsRelay(t *testing.T) {
	for _, mode := range []string{"web-misuse", "web-later-misuse"} {
		t.Run(mode, func(t *testing.T) {
			ResetRelayHaltForTests()
			t.Cleanup(ResetRelayHaltForTests)
			run := runWeb(t, mode, webFixtureLease(t), webConfig(), publicAnswers)
			if run.code != "relay_misuse" || !RelayHalted() {
				t.Fatal("misuse not latched", run.code)
			}
			if WebOfferServable(webConfig(), webFixtureLease(t), nil) {
				t.Fatal("halted node still offers web")
			}
		})
	}
}

// A hop the verifier ended before opening the node's request is the node's
// uncertain attempt: never relay misuse, never a halt. Three within ten
// minutes rest relay, which declines web offers until it ends on its own.
func TestWebRunUnopenedIsUncertainAndRestsRelay(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	// After a verified first hop the job stands, as for any later failure.
	if run := runWeb(t, "web-later-unopened", webFixtureLease(t), webConfig(), publicAnswers); run.code != "" || len(run.inputs) != 2 {
		t.Fatalf("later unopened hop: code %q, %d hops", run.code, len(run.inputs))
	}
	if run := runWeb(t, "web-unopened", webFixtureLease(t), webConfig(), publicAnswers); run.code != "execution_uncertain" || RelayHalted() {
		t.Fatalf("unopened first hop: code %q halted %v", run.code, RelayHalted())
	}
	if !WebOfferServable(webConfig(), webFixtureLease(t), nil) || RelayPaused() {
		t.Fatal("two unopened sessions rested relay")
	}
	if run := runWeb(t, "web-unopened", webFixtureLease(t), webConfig(), publicAnswers); run.code != "execution_uncertain" {
		t.Fatal(run.code)
	}
	if RelayHalted() || !RelayPaused() || WebOfferServable(webConfig(), webFixtureLease(t), nil) {
		t.Fatalf("third unopened session: halted %v paused %v", RelayHalted(), RelayPaused())
	}
	// A page that starts during the rest was accepted during it or just
	// before it began: it sends nothing and fails as the node's service.
	if run := runWeb(t, "web-final", webFixtureLease(t), webConfig(), publicAnswers); run.code != "service_unavailable" || len(run.inputs) != 0 {
		t.Fatalf("page during a rest: code %q, %d hops", run.code, len(run.inputs))
	}
	ResetRelayHaltForTests()
	if run := runWeb(t, "web-final", webFixtureLease(t), webConfig(), publicAnswers); run.code != "" || len(run.inputs) != 1 {
		t.Fatalf("page after the rest: code %q, %d hops", run.code, len(run.inputs))
	}
}

func TestWebRunDeadline(t *testing.T) {
	ResetRelayHaltForTests()
	l := webFixtureLease(t)
	l.LeaseDeadline = time.Now().Add(webReportMargin + 2500*time.Millisecond)
	l.SettlementDeadline = l.LeaseDeadline
	started := time.Now()
	run := runWeb(t, "web-sleep", l, webConfig(), publicAnswers)
	if run.code != "expired" || len(run.inputs) != 1 || run.inputs[0].TimeoutMS > 2500 || time.Since(started) > 5*time.Second {
		t.Fatal("deadline not enforced", run.code, time.Since(started))
	}
	l.LeaseDeadline = time.Now().Add(webReportMargin + 500*time.Millisecond)
	l.SettlementDeadline = l.LeaseDeadline
	if run = runWeb(t, "web-final", l, webConfig(), publicAnswers); run.code != "expired" || len(run.inputs) != 0 {
		t.Fatal("a hop with under a second left ran", run.code)
	}
}

// The proxy reaches the helper, which needs it, and nothing else: no status,
// heartbeat, formatted configuration or log line repeats it.
func TestWebProxyStaysLocal(t *testing.T) {
	ResetRelayHaltForTests()
	proxy, err := config.ParseWebProxy("http://synthetic-user:synthetic-secret@proxy.synthetic.invalid:8080")
	if err != nil {
		t.Fatal(err)
	}
	c := webConfig()
	c.WebEgressProxy = proxy
	run := runWeb(t, "web-final", webFixtureLease(t), c, publicAnswers)
	if run.code != "" || len(run.inputs) != 1 {
		t.Fatal(run.code)
	}
	in := run.inputs[0]
	if in.Proxy == nil || in.Proxy.Host != "proxy.synthetic.invalid" || in.Proxy.Port != 8080 || in.Proxy.Authorization != "Basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXNlY3JldA==" || in.IP != "93.184.215.14" {
		t.Fatalf("proxy hop input %+v", in.Proxy)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		text := fmt.Sprintf(format, c) + fmt.Sprintf(format, *c.WebEgressProxy) + fmt.Sprintf(format, c.WebEgressProxy)
		for _, secret := range []string{"synthetic-secret", "synthetic-user", "proxy.synthetic.invalid", "c3ludGhldGlj"} {
			if strings.Contains(text, secret) {
				t.Fatalf("%s prints the proxy: %s", format, secret)
			}
		}
	}
}

func TestWebProofTrafficSamplesEachHop(t *testing.T) {
	ResetRelayHaltForTests()
	var mu sync.Mutex
	samples := []attempts.ProofSample{}
	begun := 0
	ctx := WithProofObserver(context.Background(), func() (func(attempts.ProofSample) error, error) {
		mu.Lock()
		begun++
		ordinal := begun
		mu.Unlock()
		return func(s attempts.ProofSample) error {
			mu.Lock()
			defer mu.Unlock()
			s.Ordinal = ordinal
			samples = append(samples, s)
			return nil
		}, nil
	})
	t.Setenv("SCARLETT_FAKE_PROVER", "web-chain")
	r := &fakeResolver{answers: publicAnswers}
	if code := (Web{Config: webConfig(), Resolver: r.resolve, Egress: staticEgress()}).Run(ctx, webFixtureLease(t)); code != "" {
		t.Fatal(code)
	}
	if len(samples) != 3 {
		t.Fatal("one sample per hop", len(samples))
	}
	for i, s := range samples {
		if s.Ordinal != i+1 || s.State != "complete" || *s.SentBytes != uint64(900+i) || *s.ReceivedBytes != 4000 {
			t.Fatalf("sample %d: %+v", i, s)
		}
	}
}

func TestParseWebSummaryStatusRange(t *testing.T) {
	for _, tc := range []struct {
		status string
		ok     bool
	}{{"200", true}, {"404", true}, {"999", true}, {"103", false}, {"1000", false}} {
		line := []byte(`{"status":"proof_sent","hop":0,"url":"https://example.com/","status_code":` + tc.status + `,"final":true}`)
		out, err := parseWebSummary(line, false, 0, "https://example.com/", 5)
		if (err == nil) != tc.ok || tc.ok && !out.final {
			t.Fatalf("status %s: %+v %v", tc.status, out, err)
		}
	}
}

// A verifier at its web session limit answers verifier_busy: the hop is
// repeated after 1, 2, 4 and then every 5 seconds while a second of its
// budget would remain, and never reported as a job code.
func TestWebRunRetriesABusyVerifier(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	run := runWeb(t, "web-busy", webFixtureLease(t), webConfig(), publicAnswers)
	if run.code != "" || len(run.inputs) != 3 {
		t.Fatal("busy verifier not retried", run.code, len(run.inputs))
	}
	for i, in := range run.inputs {
		if in.Hop != 0 || in.URL != "https://example.com/" || in.TimeoutMS > 280000 {
			t.Fatalf("retry %d input %+v", i, in)
		}
	}
	// Busy for the whole budget: the hop fails as a fetch failure once less
	// than a second would remain after the next wait. The budget leaves room
	// for a slow fake prover start (CI macOS Intel takes over 0.7 s).
	l := webFixtureLease(t)
	l.LeaseDeadline = time.Now().Add(webReportMargin + 6*time.Second)
	l.SettlementDeadline = l.LeaseDeadline
	log := filepath.Join(t.TempDir(), "relay-web.log")
	t.Setenv("SCARLETT_FAKE_PROVER", "web-busy-always")
	t.Setenv("SCARLETT_FAKE_WEB_LOG", log)
	started := time.Now()
	w := Web{Config: webConfig(), Resolver: (&fakeResolver{answers: publicAnswers}).resolve, Egress: staticEgress(), busyWait: func(int) time.Duration { return 300 * time.Millisecond }}
	if code := w.Run(context.Background(), l); code != "web_fetch_failed" || time.Since(started) > 8*time.Second {
		t.Fatal("always busy", code, time.Since(started))
	}
	raw, _ := os.ReadFile(log)
	if tries := bytes.Count(raw, []byte("\n")); tries < 2 || tries > 20 {
		t.Fatal("tries", tries)
	}
	got := []time.Duration{}
	for try := range 6 {
		got = append(got, webBusyBackoff[min(try, len(webBusyBackoff)-1)])
	}
	if fmt.Sprint(got) != "[1s 2s 4s 5s 5s 5s]" {
		t.Fatal("backoff", got)
	}
}

// A first hop over the page ceiling fails as page_too_large at the wire
// stage, at least one byte over (the coordinator reads the verifier's own
// count); a later hop over it leaves the job proven, as any later failure.
func TestWebRunPageTooLarge(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	run := runWeb(t, "web-too-large", webFixtureLease(t), webConfig(), publicAnswers)
	if run.report != (WebReport{Code: "page_too_large", Stage: "wire", ObservedBytes: coordinator.PageMax + 1}) || len(run.inputs) != 1 {
		t.Fatalf("%+v", run.report)
	}
	if run = runWeb(t, "web-later-too-large", webFixtureLease(t), webConfig(), publicAnswers); run.report != (WebReport{}) || len(run.inputs) != 2 {
		t.Fatalf("later hop: %+v", run.report)
	}
	if maxWebResponseBytes != 67108864 || webHopLimit != 280*time.Second {
		t.Fatal("limits")
	}
}

func TestWebGatewayChecksEveryHop(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	for _, host := range []string{"p.webshare.io", "gate.decodo.com"} {
		t.Run(host, func(t *testing.T) {
			c := webConfig()
			c.WebEgressProxy = &config.WebProxy{Host: host, Port: 7000, Authorization: "Basic dGVzdDp0ZXN0"}
			answers := map[string][]netip.Addr{host + ".": addrs("1.1.1.1")}
			for k, v := range publicAnswers {
				answers[k] = v
			}
			run := runWeb(t, "web-chain", webFixtureLease(t), c, answers)
			if run.code != "" || len(run.inputs) != 3 || len(run.asked) != 6 {
				t.Fatalf("chain %s, inputs %d, lookups %v", run.code, len(run.inputs), run.asked)
			}
			for i, in := range run.inputs {
				if !in.ProxyHostname || in.Proxy == nil || in.Proxy.Host != "1.1.1.1" || in.Proxy.Port != 7000 || in.Proxy.Authorization != c.WebEgressProxy.Authorization || run.asked[i*2+1] != host+"." || in.IP == "1.1.1.1" {
					t.Fatalf("bad gateway at hop %d", i)
				}
			}
			answers[host+"."] = addrs("1.1.1.1", "10.1.2.3")
			run = runWeb(t, "web-final", webFixtureLease(t), c, answers)
			if run.code != "web_proxy_failed" || len(run.inputs) != 0 {
				t.Fatalf("unsafe gateway: %s", run.code)
			}
			answers["example.com"] = addrs("93.184.215.14", "::1")
			run = runWeb(t, "web-final", webFixtureLease(t), c, answers)
			if run.code != "web_egress_denied" || len(run.inputs) != 0 || len(run.asked) != 1 {
				t.Fatalf("unsafe site: %s", run.code)
			}
		})
	}
}

func TestWebGatewayPredial(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	_, _, log := useWebDaemon(t, "web-final")
	webDaemonEnabled.Store(false)
	w := webWorkerFor(map[string][]netip.Addr{"example.com": publicAnswers["example.com"], "gate.decodo.com.": addrs("1.1.1.1")})
	w.Config.WebEgressProxy = &config.WebProxy{Host: "gate.decodo.com", Port: 7000}
	p := w.StartPredial(context.Background(), webOffer(t))
	if p == nil {
		t.Fatal("missing pre-dial")
	}
	defer p.Cancel()
	lines := eventually(t, log, 1)
	data, _ := json.Marshal(lines[0]["input"])
	var in webHopInput
	if json.Unmarshal(data, &in) != nil || !in.ProxyHostname || in.Proxy == nil || in.Proxy.Host != "1.1.1.1" || in.IP != "93.184.215.14" || in.Token != "" {
		t.Fatal("unsafe pre-dial")
	}
}

func TestWebProxyPair(t *testing.T) {
	answers := map[string][]netip.Addr{"p.webshare.io.": addrs("1.1.1.1"), "gate.decodo.com.": addrs("8.8.8.8")}
	w := webWorkerFor(answers)
	w.Config.WebEgressProxy = &config.WebProxy{Host: "p.webshare.io", Port: 80, Authorization: "Basic first", Second: &config.WebProxy{Host: "gate.decodo.com", Port: 7000, Authorization: "Basic second"}}
	for _, host := range []string{"site.example", "www.site.example", "another.example"} {
		in := webHopInput{URL: "https://" + host + "/"}
		ip, auth := "8.8.8.8", "Basic second"
		if host == "another.example" {
			ip, auth = "1.1.1.1", "Basic first"
		}
		if !w.setWebProxy(context.Background(), &in) || in.Proxy == nil || !in.ProxyHostname || in.Proxy.Host != ip || in.Proxy.Authorization != auth {
			t.Fatal("wrong gateway for", host)
		}
	}
	answers["gate.decodo.com."] = addrs("8.8.8.8", "::1")
	if w.setWebProxy(context.Background(), &webHopInput{URL: "https://site.example/"}) {
		t.Fatal("unsafe route or fallback")
	}
}
