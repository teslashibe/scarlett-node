package main

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	yaml "go.yaml.in/yaml/v2"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

// stubBrowser is a browser tier that reports a fixed status.
type stubBrowser struct {
	mu     sync.Mutex
	status worker.BrowserStatus
}

func (s *stubBrowser) Status() worker.BrowserStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}
func (s *stubBrowser) set(status worker.BrowserStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}
func (*stubBrowser) Prewarm() {}
func (*stubBrowser) Fetch(context.Context, worker.BrowserFetchRequest) (worker.BrowserFetchResult, error) {
	return worker.BrowserFetchResult{}, worker.ErrBrowserUnavailable
}

func readyBrowser(capacity int) worker.BrowserStatus {
	return worker.BrowserStatus{Ready: true, Capacity: capacity, Version: "155.0.8059.39", Engine: "scrapling/0.4.15+scarlett.2", UserAgent: "synthetic", KillBytes: 6 << 30}
}

func browserEntry(t *testing.T, p *servicePool) (coordinator.ServiceHealth, coordinator.BrowserHealth) {
	t.Helper()
	h := healthKind(t, p, "web")
	if h.Browser == nil {
		t.Fatal("enabled web entry without browser")
	}
	return h, *h.Browser
}

func TestWebBrowserReadinessInsideWebCapacity(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	p := poolFixture(t, "codex", "x_read", "web")
	// Off by configuration: disabled, and the other kinds carry no browser.
	if _, b := browserEntry(t, p); !reflect.DeepEqual(b, coordinator.BrowserHealth{State: "unavailable", Reason: "disabled"}) {
		t.Fatalf("browser off: %+v", b)
	}
	for _, kind := range []string{"codex", "x_read"} {
		if healthKind(t, p, kind).Browser != nil {
			t.Fatal("browser on", kind)
		}
	}
	p.config.WebBrowser = true
	if _, b := browserEntry(t, p); b.Reason != "runtime_missing" || b.Capacity != 0 {
		t.Fatalf("no runtime: %+v", b)
	}
	tier := &stubBrowser{}
	p.browser = tier
	for _, reason := range []string{"memory_low", "disk_low", "runtime_missing", "runtime_invalid", "browser_downloading", "browser_download_failed", "browser_invalid", "deps_missing", "sandbox_unavailable", "helper_failed"} {
		tier.set(worker.BrowserStatus{Reason: reason})
		if _, b := browserEntry(t, p); !reflect.DeepEqual(b, coordinator.BrowserHealth{State: "unavailable", Reason: reason}) {
			t.Fatalf("%s: %+v", reason, b)
		}
		if _, ok := p.acquireAccount("web", "browser"); ok {
			t.Fatal("browser slot while", reason)
		}
	}
	// The reason set is closed: a helper's launch_failed marker, or anything
	// else unknown, is reported as helper_failed.
	for _, reason := range []string{"launch_failed", "", "disabled", "web_unavailable", "SECRET"} {
		tier.set(worker.BrowserStatus{Reason: reason})
		if _, b := browserEntry(t, p); b.Reason != "helper_failed" {
			t.Fatalf("%q reported as %+v", reason, b)
		}
	}
	tier.set(readyBrowser(2))
	if h, b := browserEntry(t, p); !reflect.DeepEqual(b, coordinator.BrowserHealth{State: "ready", Capacity: 2, Version: "155.0.8059.39", KillBytes: 6 << 30}) || h.Capacity != 4 {
		t.Fatalf("ready browser: %+v in %+v", b, h)
	}
	// A ready browser always says where it is killed; without that it is a
	// broken helper.
	noKill := readyBrowser(2)
	noKill.KillBytes = 0
	tier.set(noKill)
	if _, b := browserEntry(t, p); !reflect.DeepEqual(b, coordinator.BrowserHealth{State: "unavailable", Reason: "helper_failed"}) {
		t.Fatalf("ready browser without kill_bytes: %+v", b)
	}
	tier.set(readyBrowser(2))
	// The operator's solvers are reported by name, known names only, once
	// each, and only while the browser is ready.
	solving := readyBrowser(2)
	solving.Solvers = []string{"2captcha", "capmonster", "anticaptcha", "capmonster", "KEY-0123456789"}
	tier.set(solving)
	if _, b := browserEntry(t, p); !reflect.DeepEqual(b.Solvers, []string{"capmonster", "2captcha"}) {
		t.Fatalf("solvers: %+v", b)
	}
	solving.Ready, solving.Reason = false, "helper_failed"
	tier.set(solving)
	if _, b := browserEntry(t, p); b.Solvers != nil {
		t.Fatalf("solvers on an unavailable browser: %+v", b)
	}
	tier.set(readyBrowser(2))
	// A browser lease holds a browser slot inside its web slot.
	first, ok := p.acquireAccount("web", "browser")
	second, ok2 := p.acquireAccount("web", "browser")
	if !ok || !ok2 {
		t.Fatal("browser slots refused")
	}
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("browser exceeded its capacity")
	}
	relay, ok := p.acquireAccount("web")
	if !ok {
		t.Fatal("relay web refused while the browser is full")
	}
	if h, b := browserEntry(t, p); h.InFlight != 3 || b.InFlight != 2 || b.Capacity != 2 {
		t.Fatalf("occupied: web %d, browser %+v", h.InFlight, b)
	}
	p.finishAccount(first, "web_browser_failed")
	if h, b := browserEntry(t, p); h.InFlight != 2 || b.InFlight != 1 || h.State != "configured" {
		t.Fatalf("browser failure changed web: %+v %+v", h, b)
	}
	p.finishAccount(second, "")
	p.finishAccount(relay, "")
	if h, b := browserEntry(t, p); h.InFlight != 0 || b.InFlight != 0 || h.State != "ready" {
		t.Fatalf("released: %+v %+v", h, b)
	}
	// Capacity never exceeds web's, nor 16.
	tier.set(readyBrowser(9))
	if _, b := browserEntry(t, p); b.Capacity != 4 {
		t.Fatalf("browser capacity above web's 4: %+v", b)
	}
	p.config.WebConcurrency = 32
	p.entries["web"].capacity = 32
	tier.set(readyBrowser(17))
	if h, b := browserEntry(t, p); b.Capacity != 16 || h.Capacity != 32 {
		t.Fatalf("browser capacity above 16: %+v in %+v", b, h)
	}
	tier.set(readyBrowser(9))
	p.config.WebConcurrency = 1
	p.entries["web"].capacity = 1
	if h, b := browserEntry(t, p); b.Capacity != 1 || b.Capacity > h.Capacity {
		t.Fatalf("browser capacity above web's: %+v %+v", b, h)
	}
	tier.set(worker.BrowserStatus{Ready: true, Capacity: 2})
	if _, b := browserEntry(t, p); b.Reason != "helper_failed" {
		t.Fatalf("ready without a version: %+v", b)
	}
	// Web itself unavailable: the browser says so too.
	tier.set(readyBrowser(2))
	worker.HaltRelay("test")
	if h, b := browserEntry(t, p); h.State != "unreachable" || !reflect.DeepEqual(b, coordinator.BrowserHealth{State: "unavailable", Reason: "web_unavailable"}) {
		t.Fatalf("halted relay: %+v %+v", h, b)
	}
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("browser slot with relay halted")
	}
}

// A cloud supplier's browser: 16 slots inside 24 web slots. 16 browser
// leases run at once, a 17th is refused while relay work fills web's other 8
// slots, and a released slot takes the next lease. A browser whose tier
// reports more than web is held to web's capacity and never overcommits it.
func TestWebBrowserSixteenSlotsInsideWebCapacity(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	p := poolFixture(t, "web")
	p.config.WebBrowser = true
	tier := &stubBrowser{}
	p.browser = tier
	p.config.WebConcurrency = 24
	p.entries["web"].capacity = 24
	tier.set(readyBrowser(16))
	if h, b := browserEntry(t, p); b.State != "ready" || b.Capacity != 16 || h.Capacity != 24 {
		t.Fatalf("sixteen in 24: %+v in %+v", b, h)
	}
	var browsers []*accountLease
	for i := 0; i < 16; i++ {
		l, ok := p.acquireAccount("web", "browser")
		if !ok {
			t.Fatal("browser slot refused at", i)
		}
		browsers = append(browsers, l)
	}
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("17th browser lease")
	}
	var relays []*accountLease
	for i := 0; i < 8; i++ {
		l, ok := p.acquireAccount("web")
		if !ok {
			t.Fatal("relay slot refused beside 16 browser pages at", i)
		}
		relays = append(relays, l)
	}
	if _, ok := p.acquireAccount("web"); ok {
		t.Fatal("web exceeded its capacity")
	}
	if h, b := browserEntry(t, p); h.InFlight != 24 || b.InFlight != 16 || b.Capacity != 16 {
		t.Fatalf("full: web %+v, browser %+v", h, b)
	}
	// Release one browser page: the next browser lease takes its slot.
	p.finishAccount(browsers[0], "")
	if _, b := browserEntry(t, p); b.InFlight != 15 {
		t.Fatalf("released: %+v", b)
	}
	again, ok := p.acquireAccount("web", "browser")
	if !ok {
		t.Fatal("re-admit refused")
	}
	browsers[0] = again
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("17th browser lease after re-admit")
	}
	for _, l := range append(browsers, relays...) {
		p.finishAccount(l, "")
	}
	if h, b := browserEntry(t, p); h.InFlight != 0 || b.InFlight != 0 {
		t.Fatalf("drained: %+v %+v", h, b)
	}
	// Overcommit: a 16-slot tier inside web 12 advertises and takes 12.
	p.config.WebConcurrency = 12
	p.entries["web"].capacity = 12
	if _, b := browserEntry(t, p); b.Capacity != 12 {
		t.Fatalf("browser above web 12: %+v", b)
	}
	var twelve []*accountLease
	for i := 0; i < 12; i++ {
		l, ok := p.acquireAccount("web", "browser")
		if !ok {
			t.Fatal("browser slot refused inside web 12 at", i)
		}
		twelve = append(twelve, l)
	}
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("browser lease past web's capacity")
	}
	if h, b := browserEntry(t, p); b.InFlight != 12 || h.InFlight != 12 || b.InFlight > b.Capacity || b.Capacity > h.Capacity {
		t.Fatalf("web 12 full: %+v %+v", h, b)
	}
	for _, l := range twelve {
		p.finishAccount(l, "")
	}
	// Web lowered under browser pages already running (the adaptive limit):
	// running pages keep their slots, so web and the browser inside it read
	// 8 of 8 rather than more in flight than slots, and nothing more is
	// admitted until they drain under the new limit.
	p.config.WebConcurrency = 16
	p.entries["web"].capacity = 16
	var held []*accountLease
	for i := 0; i < 8; i++ {
		l, ok := p.acquireAccount("web", "browser")
		if !ok {
			t.Fatal("browser slot refused at", i)
		}
		held = append(held, l)
	}
	p.entries["web"].capacity = 4
	if h, b := browserEntry(t, p); b.Capacity != 8 || b.InFlight != 8 || h.Capacity != 8 || h.InFlight != 8 {
		t.Fatalf("lowered web: %+v in %+v", b, h)
	}
	if _, ok := p.acquireAccount("web", "browser"); ok {
		t.Fatal("browser lease while web is over its new limit")
	}
	for _, l := range held {
		p.finishAccount(l, "")
	}
	// Compatibility: a 4-slot browser inside web 4.
	p.config.WebConcurrency = 4
	p.entries["web"].capacity = 4
	tier.set(readyBrowser(4))
	if h, b := browserEntry(t, p); b.Capacity != 4 || h.Capacity != 4 {
		t.Fatalf("four in four: %+v in %+v", b, h)
	}
}

// Every browser entry the node can send satisfies the spec: required on an
// enabled web entry and nowhere else, a closed reason exactly when
// unavailable, capacity within 1-16 and web's capacity, in-flight within it.
func TestWebBrowserHeartbeatMatchesTheSpec(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	raw, err := os.ReadFile("api/node-v1.openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[any]any
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	browserSchema := spec["components"].(map[any]any)["schemas"].(map[any]any)["BrowserHealth"].(map[any]any)
	properties := browserSchema["properties"].(map[any]any)
	reasons := []string{}
	for _, r := range properties["reason"].(map[any]any)["enum"].([]any) {
		reasons = append(reasons, r.(string))
	}
	// The spec's ceiling is the node's: 16 slots, 16 in flight.
	for _, field := range []string{"capacity", "in_flight"} {
		if max, _ := properties[field].(map[any]any)["maximum"].(int); max != config.MaxWebBrowserConcurrency {
			t.Fatalf("BrowserHealth.%s maximum %v", field, properties[field].(map[any]any)["maximum"])
		}
	}
	p := poolFixture(t, "codex", "x_read", "web")
	tier := &stubBrowser{}
	check := func(label string) {
		t.Helper()
		encoded, _ := json.Marshal(p.health())
		var services []map[string]any
		if err := json.Unmarshal(encoded, &services); err != nil {
			t.Fatal(err)
		}
		for _, s := range services {
			b, present := s["browser"].(map[string]any)
			if present != (s["kind"] == "web" && s["state"] != "not_added") {
				t.Fatalf("%s: browser placement on %v", label, s["kind"])
			}
			if !present {
				continue
			}
			for field := range b {
				if properties[field] == nil {
					t.Fatalf("%s: field outside the spec: %s", label, field)
				}
			}
			state, reason := b["state"].(string), b["reason"]
			capacity, inFlight := int(b["capacity"].(float64)), int(b["in_flight"].(float64))
			webCapacity := int(s["capacity"].(float64))
			switch state {
			case "ready":
				if reason != nil || b["version"] == nil || b["kill_bytes"] == nil || capacity < 1 || capacity > config.MaxWebBrowserConcurrency || capacity > webCapacity {
					t.Fatalf("%s: ready entry %v (web capacity %d)", label, b, webCapacity)
				}
			case "unavailable":
				if r, _ := reason.(string); !slices.Contains(reasons, r) || capacity != 0 || b["version"] != nil || b["kill_bytes"] != nil {
					t.Fatalf("%s: unavailable entry %v", label, b)
				}
			default:
				t.Fatalf("%s: state %q", label, state)
			}
			if inFlight < 0 || inFlight > capacity {
				t.Fatalf("%s: in_flight %d over capacity %d", label, inFlight, capacity)
			}
		}
	}
	check("off")
	p.config.WebBrowser = true
	check("no runtime")
	p.browser = tier
	for _, status := range []worker.BrowserStatus{{Reason: "browser_downloading"}, {Reason: "launch_failed"}, readyBrowser(1), readyBrowser(4)} {
		tier.set(status)
		check("status " + status.Reason)
	}
	held, ok := p.acquireAccount("web", "browser")
	if !ok {
		t.Fatal("browser slot refused")
	}
	tier.set(worker.BrowserStatus{Reason: "helper_failed"})
	check("busy then failed")
	p.finishAccount(held, "web_browser_failed")
	check("released")
	// A cloud supplier: 16 browser slots inside web 24, idle and full.
	p.config.WebConcurrency = 24
	p.entries["web"].capacity = 24
	tier.set(readyBrowser(16))
	check("sixteen idle")
	var sixteen []*accountLease
	for i := 0; i < 16; i++ {
		l, ok := p.acquireAccount("web", "browser")
		if !ok {
			t.Fatal("browser slot refused at", i)
		}
		sixteen = append(sixteen, l)
	}
	check("sixteen full")
	for _, l := range sixteen {
		p.finishAccount(l, "")
	}
	p.config.WebConcurrency = 4
	p.entries["web"].capacity = 4
	worker.HaltRelay("test")
	check("relay halted")
	// The status file and the local status command carry the entry too.
	worker.ResetRelayHaltForTests()
	tier.set(readyBrowser(2))
	status := runtimeStatus{Version: coordinator.Version, State: "running", NodeID: "synthetic-node", Services: p.health(), Release: coordinator.NodeRelease}
	if err := saveRuntimeStatus(p.config.StateDir, status); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCARLETT_STATE_DIR", p.config.StateDir)
	var out strings.Builder
	if err := localCommand("status", &out); err != nil || !strings.Contains(out.String(), `"browser":{"state":"ready","capacity":2,"in_flight":0,"version":"155.0.8059.39","kill_bytes":6442450944}`) {
		t.Fatal("status output", err, out.String())
	}
}

func TestWebBrowserOutcomesNeverRestTheNode(t *testing.T) {
	for _, code := range []string{"web_browser_unavailable", "web_browser_failed"} {
		if restsNode(true, code) || restsNode(false, code) {
			t.Fatal("browser outcome rests the node:", code)
		}
	}
}
