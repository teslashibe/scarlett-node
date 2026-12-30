package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/process"
)

const (
	daemonMaxMessage = 1 << 20
	daemonReadyWait  = 5 * time.Second

	daemonCrashLimit  = 3
	daemonCrashWindow = 5 * time.Minute

	daemonQueue = 256

	webWarmConnections = 2
)

var webDaemonEnabled atomic.Bool

func init() { webDaemonEnabled.Store(true) }

var webDaemonVerbose = os.Getenv("SCARLETT_WEB_DAEMON_LOG") == "1"

const daemonLogLines = 256

func daemonDetail(format string, args ...any) {
	if webDaemonVerbose {
		fmt.Fprintf(os.Stderr, "web daemon: node: "+format+"\n", args...)
	}
}

type daemonLog struct {
	mu      sync.Mutex
	partial []byte
	last    string
	lines   chan string
	dropped int
	closed  bool
}

func newDaemonLog() *daemonLog {
	l := &daemonLog{lines: make(chan string, daemonLogLines)}
	go func() {
		for line := range l.lines {
			fmt.Fprintln(os.Stderr, "web daemon:", line)
		}
	}()
	return l
}

func (l *daemonLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return len(p), nil
	}
	l.partial = append(l.partial, p...)
	for {
		at := bytes.IndexByte(l.partial, '\n')
		if at < 0 {
			break
		}
		l.line(string(l.partial[:at]))
		l.partial = l.partial[at+1:]
	}
	if len(l.partial) > 4<<10 {
		l.line(string(l.partial))
		l.partial = nil
	}
	return len(p), nil
}

func (l *daemonLog) line(raw string) {
	line := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	if line == "" {
		return
	}
	line = line[:min(len(line), 240)]
	l.last = line
	if l.dropped > 0 {
		select {
		case l.lines <- fmt.Sprintf("(%d lines dropped)", l.dropped):
			l.dropped = 0
		default:
		}
	}
	select {
	case l.lines <- line:
	default:
		l.dropped++
	}
}

func (l *daemonLog) close() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.last
	}
	if len(l.partial) > 0 {
		l.line(string(l.partial))
		l.partial = nil
	}
	l.closed = true
	close(l.lines)
	return l.last
}

type daemonKey struct {
	prover, verifier, verifierCA string
	plaintextFixture             bool
}

func daemonKeyOf(c config.Config) daemonKey {
	return daemonKey{c.Prover, c.Verifier, c.VerifierCA, c.VerifierPlaintextFixture}
}

type daemonReply struct {
	Type        string          `json:"type"`
	ID          string          `json:"id"`
	Version     int             `json:"version"`
	Summary     json.RawMessage `json:"summary"`
	Class       string          `json:"class"`
	Error       string          `json:"error"`
	Presented   bool            `json:"presented"`
	Diagnostics json.RawMessage `json:"diagnostics"`
}

type daemonHop struct {
	id        string
	final     chan daemonReply
	presented atomic.Bool
}

type webDaemon struct {
	key   daemonKey
	queue chan []byte
	stop  context.CancelFunc
	ready chan struct{}
	gone  chan struct{}
	once  sync.Once

	log *daemonLog

	mu   sync.Mutex
	hops map[string]*daemonHop
	dead bool

	stopped bool
	next    uint64
	pool    int
}

var webDaemons = struct {
	sync.Mutex
	running  map[daemonKey]*webDaemon
	starting map[daemonKey]bool
	crashes  map[daemonKey][]time.Time
}{running: map[daemonKey]*webDaemon{}, starting: map[daemonKey]bool{}, crashes: map[daemonKey][]time.Time{}}

var webBusy atomic.Int64

func webHopBusy(c config.Config) func() {
	webBusy.Add(1)
	updateWebPool(c)
	var once sync.Once
	return func() {
		once.Do(func() {
			webBusy.Add(-1)
			updateWebPool(c)
		})
	}
}

func webPoolSize(c config.Config) int {
	if RelayHalted() {
		return 0
	}
	return max(0, min(webWarmConnections, c.WebConcurrency-int(webBusy.Load())))
}

func updateWebPool(c config.Config) {
	webDaemons.Lock()
	d := webDaemons.running[daemonKeyOf(c)]
	webDaemons.Unlock()
	if d != nil {
		d.setPool(webPoolSize(c))
	}
}

func daemonFor(c config.Config) *webDaemon {
	if !webDaemonEnabled.Load() || c.Prover == "" || c.Verifier == "" || RelayHalted() {
		return nil
	}
	key := daemonKeyOf(c)
	webDaemons.Lock()
	if d := webDaemons.running[key]; d != nil {
		webDaemons.Unlock()
		return d
	}
	recent := webDaemons.crashes[key][:0]
	for _, at := range webDaemons.crashes[key] {
		if time.Since(at) < daemonCrashWindow {
			recent = append(recent, at)
		}
	}
	webDaemons.crashes[key] = recent

	if len(recent) >= daemonCrashLimit || webDaemons.starting[key] {
		webDaemons.Unlock()
		return nil
	}
	webDaemons.starting[key] = true
	webDaemons.Unlock()
	d := startDaemon(key)
	webDaemons.Lock()
	delete(webDaemons.starting, key)
	if d != nil {
		webDaemons.running[key] = d
	}
	webDaemons.Unlock()
	if d == nil {
		return nil
	}
	d.setPool(webPoolSize(c))
	return d
}

func StopWebDaemons() {
	webDaemons.Lock()
	running := webDaemons.running
	webDaemons.running = map[daemonKey]*webDaemon{}
	webDaemons.Unlock()
	for _, d := range running {
		d.fail(false)
	}
}

func startDaemon(key daemonKey) *webDaemon {
	ctx, stop := context.WithCancel(context.Background())
	d := &webDaemon{key: key, queue: make(chan []byte, daemonQueue), stop: stop, ready: make(chan struct{}), gone: make(chan struct{}), hops: map[string]*daemonHop{}, pool: -1}
	cmd := exec.CommandContext(ctx, key.prover, "serve")
	if webDaemonVerbose {
		cmd.Env = append(os.Environ(), "SCARLETT_SERVE_LOG=1")
	}
	stdin, err := cmd.StdinPipe()

	stdoutR, stdoutW, pipeErr := os.Pipe()
	if err != nil || pipeErr != nil {
		stop()
		webDaemons.Lock()
		webDaemons.crashes[key] = append(webDaemons.crashes[key], time.Now())
		webDaemons.Unlock()
		return nil
	}
	d.log = newDaemonLog()
	cmd.Stdout, cmd.Stderr = stdoutW, d.log
	exited := make(chan struct{})
	go func() {
		process.Run(cmd)
		stdoutW.Close()
		close(exited)
	}()
	go func() {

		<-exited
		last := d.log.close()
		d.mu.Lock()
		stopped := d.stopped
		d.mu.Unlock()
		if !stopped {
			fmt.Fprintln(os.Stderr, "web helper daemon ended:", last)
		}
	}()
	go d.write(stdin)
	go d.read(stdoutR)
	select {
	case <-d.ready:
		return d
	case <-d.gone:
		return nil
	case <-time.After(daemonReadyWait):
		d.fail(true)
		return nil
	}
}

func (d *webDaemon) write(stdin io.WriteCloser) {
	defer stdin.Close()
	for message := range d.queue {
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(message)))
		if _, err := stdin.Write(append(frame, message...)); err != nil {
			d.fail(true)
			return
		}
	}
}

func (d *webDaemon) read(stdout *os.File) {
	defer stdout.Close()
	var head [4]byte
	for {
		if _, err := io.ReadFull(stdout, head[:]); err != nil {
			break
		}
		size := binary.BigEndian.Uint32(head[:])
		if size > daemonMaxMessage {
			break
		}
		message := make([]byte, size)
		if _, err := io.ReadFull(stdout, message); err != nil {
			break
		}
		var reply daemonReply
		if json.Unmarshal(message, &reply) != nil {
			break
		}
		switch reply.Type {
		case "ready":
			if reply.Version != 1 {
				d.fail(true)
				return
			}
			d.once.Do(func() { close(d.ready) })
		case "presenting":
			d.mu.Lock()
			h := d.hops[reply.ID]
			if h != nil {
				h.presented.Store(true)
			}
			d.mu.Unlock()
			daemonDetail("hop %s: presenting (waited for: %v)", reply.ID, h != nil)
		case "summary", "error", "cancelled":
			d.mu.Lock()
			h := d.hops[reply.ID]
			delete(d.hops, reply.ID)
			d.mu.Unlock()
			daemonDetail("hop %s: %s %s (waited for: %v)", reply.ID, reply.Type, reply.Class, h != nil)
			if h != nil {
				h.final <- reply
			} else if reply.Type == "error" {

				webRelayVerdict(reply.Error)
			}
		}
	}
	d.fail(true)
}

func (d *webDaemon) fail(crashed bool) {
	d.mu.Lock()
	if d.dead {
		d.mu.Unlock()
		return
	}
	d.dead = true
	d.stopped = !crashed
	hops := d.hops
	d.hops = map[string]*daemonHop{}
	close(d.queue)
	close(d.gone)
	d.mu.Unlock()
	for _, h := range hops {
		h.final <- daemonReply{Type: "crashed", ID: h.id, Presented: h.presented.Load()}
	}
	webDaemons.Lock()
	if webDaemons.running[d.key] == d {
		delete(webDaemons.running, d.key)
	}
	if crashed {
		webDaemons.crashes[d.key] = append(webDaemons.crashes[d.key], time.Now())
	}
	webDaemons.Unlock()

	time.AfterFunc(2*time.Second, d.stop)
}

func (d *webDaemon) send(request any) error {
	message, err := json.Marshal(request)
	if err != nil || len(message) > daemonMaxMessage {
		return errors.New("web daemon request is invalid")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dead {
		return errors.New("web daemon is gone")
	}
	select {
	case d.queue <- message:
		return nil
	default:

		go d.fail(true)
		return errors.New("web daemon is not keeping up")
	}
}

func (d *webDaemon) setPool(size int) {
	d.mu.Lock()
	changed := d.pool != size
	d.pool = size
	d.mu.Unlock()
	if changed {
		d.send(map[string]any{"type": "pool", "size": size, "verifier": d.key.verifier, "verifier_ca_file": nilIfEmpty(d.key.verifierCA), "plaintext_fixture": d.key.plaintextFixture})
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (d *webDaemon) startHop(in webHopInput) (*daemonHop, error) {
	d.mu.Lock()
	if d.dead {
		d.mu.Unlock()
		return nil, errors.New("web daemon is gone")
	}
	d.next++
	h := &daemonHop{id: "h" + strconv.FormatUint(d.next, 36), final: make(chan daemonReply, 1)}
	d.hops[h.id] = h
	d.mu.Unlock()
	if err := d.send(map[string]any{"type": "hop", "id": h.id, "input": in}); err != nil {
		d.forget(h.id)
		daemonDetail("hop %s: not sent: %v", h.id, err)
		return nil, err
	}
	daemonDetail("hop %s: sent (hop %d, token given: %v)", h.id, in.Hop, in.Token != "")
	return h, nil
}

func (d *webDaemon) token(h *daemonHop, token string) error {
	err := d.send(map[string]any{"type": "token", "id": h.id, "token": token})
	daemonDetail("hop %s: token sent (error: %v)", h.id, err)
	return err
}

func (d *webDaemon) cancel(h *daemonHop) {
	err := d.send(map[string]any{"type": "cancel", "id": h.id})
	daemonDetail("hop %s: cancel sent (error: %v)", h.id, err)
}

func (d *webDaemon) forget(id string) {
	d.mu.Lock()
	delete(d.hops, id)
	d.mu.Unlock()
}

func (d *webDaemon) wait(ctx context.Context, h *daemonHop) daemonReply {
	select {
	case reply := <-h.final:
		return reply
	case <-ctx.Done():
		d.forget(h.id)
		if context.Cause(ctx) == errWebHelperOverran {
			fmt.Fprintf(os.Stderr, "web daemon: hop %s got no answer by its deadline (token presented: %v); restarting the daemon\n", h.id, h.presented.Load())
			d.fail(true)
		}
		return daemonReply{Type: "timeout", ID: h.id, Presented: h.presented.Load()}
	}
}

func (d *webDaemon) run(ctx context.Context, in webHopInput) (webHelperResult, bool) {
	h, err := d.startHop(in)
	if err != nil {
		return webHelperResult{}, false
	}
	return daemonResult(d.wait(ctx, h))
}

func daemonResult(reply daemonReply) (webHelperResult, bool) {
	switch reply.Type {
	case "summary":
		return webHelperResult{fromDaemon: true, stdout: reply.Summary, dropped: len(reply.Summary) > maxWebStdout}, true
	case "error":
		return webHelperResult{fromDaemon: true, class: reply.Class, cause: reply.Error, diagnostics: reply.Diagnostics, err: errors.New("web hop failed")}, true
	case "crashed":
		if !reply.Presented {
			return webHelperResult{}, false
		}
		return webHelperResult{fromDaemon: true, class: "fetch_failed", cause: "web daemon ended during the session", err: errors.New("web daemon ended")}, true
	case "timeout":
		return webHelperResult{fromDaemon: true, class: "fetch_failed", cause: "web hop timed out", err: context.DeadlineExceeded}, true
	}
	return webHelperResult{fromDaemon: true, class: "fetch_failed", cause: "unexpected web daemon reply", err: errors.New("unexpected web daemon reply")}, true
}
