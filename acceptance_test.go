//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

func communityOffer(t *testing.T) coordinator.Lease {
	t.Helper()
	return communityRedditOffer()
}

func TestCommunityAcceptanceBeforeProviderAndLostAcknowledgementRecovery(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "acknowledged", true: "lost-acknowledgement"}[lost], func(t *testing.T) {
			l := communityOffer(t)
			dir := privateTestDir(t)
			marker := filepath.Join(dir, "synthetic-provider-calls")
			prover := filepath.Join(dir, "synthetic-prover")
			script := "#!/bin/sh\nprintf 'called\\n' >> '" + marker + "'\nprintf '{\"status\":\"proof_sent\",\"response\":\"" + syntheticRedditHTTPResponseBase64() + "\",\"verifier_sent_bytes\":0,\"verifier_received_bytes\":31,\"verifier_transport_layer\":\"tcp_payload\"}\\n'\n"
			if err := os.WriteFile(prover, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			journal := testJournal(t, filepath.Join(dir, "attempts"))
			var accepted atomic.Bool
			var posts atomic.Int32
			var acceptCalls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer synthetic-credential" {
					t.Error("missing credential")
				}
				if strings.HasSuffix(r.URL.Path, "/accept") {
					pending, e := journal.Pending()
					if e != nil || len(pending) != 1 || pending[0].ProviderAccountID != "selected-local-account" || pending[0].ProviderService != "reddit_read" {
						t.Error("account was not pinned before acceptance")
					}
					acceptCalls.Add(1)
					accepted.Store(true)
					if lost {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
						return
					}
					a := l
					a.VerifierToken = strings.Repeat("c", 64)
					json.NewEncoder(w).Encode(coordinator.LeaseAcceptance{Version: coordinator.Version, State: "leased", FundingAuthority: "production_receipt", Lease: a})
					return
				}
				if !accepted.Load() {
					t.Error("report before funded acceptance")
				}
				if r.Method == "GET" {
					json.NewEncoder(w).Encode(coordinator.AttemptStatus{Version: coordinator.Version, JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence, State: "live", ReplaySafe: true})
					return
				}
				posts.Add(1)
				if lost {
					var f coordinator.Failure
					if json.NewDecoder(r.Body).Decode(&f) != nil || f.Code != "execution_uncertain" {
						t.Error("lost acceptance did not preserve execution uncertainty")
					}
				} else if !strings.HasSuffix(r.URL.Path, "/proven") {
					t.Error("wrong proof route")
				} else {
					body, _ := io.ReadAll(r.Body)
					want, _ := json.Marshal(coordinator.Proven{Version: coordinator.Version, Attempt: l.Attempt, Fence: l.Fence})
					pending, err := journal.Pending()
					if err != nil || len(pending) != 1 || !bytes.Equal(body, want) || !bytes.Equal(pending[0].Body, want) || pending[0].SubmissionSHA256 != attempts.Hash(want) {
						t.Error("local counters changed node-v2 body or hash", err)
					} else if traffic := pending[0].ProofTraffic; traffic == nil || !traffic.WorkerFinished || len(traffic.Samples) != 1 || traffic.Samples[0].State != "complete" || *traffic.Samples[0].SentBytes != 0 || *traffic.Samples[0].ReceivedBytes != 31 {
						t.Error("accepted helper evidence not durable before submit")
					}
				}
				w.WriteHeader(204)
			}))
			defer server.Close()
			client := coordinator.New(server.URL, "synthetic-credential")
			client.HTTP = server.Client()
			session := writeSyntheticRedditSession(t, dir)
			cfg := config.Config{RedditSession: session, LocalAccountID: "selected-local-account", Executor: config.ExecutorServices, Services: []string{"reddit_read"}, Profile: l.Profile, Verifier: "locally-configured.invalid:7047", Prover: prover, MaxInputBytes: 1024, InferenceTimeout: 3 * time.Second}
			code, err := submitLease(context.Background(), client, cfg, l, journal)
			if lost {
				if err == nil || code != "" {
					t.Fatal("lost acceptance was treated as execution")
				}
				pending, e := journal.Pending()
				if e != nil || len(pending) != 1 {
					t.Fatal("journal lost uncertainty", e)
				}
				if e = recoverAttempt(context.Background(), client, journal, pending[0]); e != nil {
					t.Fatal(e)
				}
			} else if err != nil || code != "" {
				t.Fatal("valid acceptance failed", code, err)
			}
			raw, e := os.ReadFile(marker)
			if lost {
				if !os.IsNotExist(e) {
					t.Fatal("provider called without acceptance acknowledgement")
				}
			} else if e != nil || string(raw) != "called\n" {
				t.Fatal("synthetic helper was not called once", e)
			}
			cfg.LocalAccountID = "different-local-account"
			if _, err = submitLease(context.Background(), client, cfg, l, journal); err == nil {
				t.Fatal("duplicate accepted lease executed")
			}
			pending, e := journal.Pending()
			if e != nil || len(pending) != 0 || acceptCalls.Load() != 1 || posts.Load() != 1 {
				t.Fatal("duplicate/uncertain execution was replayed", e)
			}
			entries, e := os.ReadDir(filepath.Join(dir, "attempts"))
			if e != nil {
				t.Fatal(e)
			}
			for _, entry := range entries {
				if !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				raw, e := os.ReadFile(filepath.Join(dir, "attempts", entry.Name()))
				if e != nil {
					t.Fatal(e)
				}
				var record attempts.Record
				if json.Unmarshal(raw, &record) != nil || record.State != "terminal" {
					t.Fatal("terminal metadata missing")
				}
				if lost && record.ProofTraffic != nil {
					t.Fatal("unacknowledged offer invented traffic")
				}
				if !lost && (record.ProofTraffic == nil || len(record.ProofTraffic.Samples) != 1 || len(record.Body) != 0) {
					t.Fatal("duplicate/recovery lost terminal evidence")
				}
			}
		})
	}
}
func TestCommunityProviderRejectsLegacyUnfundedLease(t *testing.T) {
	l := testLease()
	j := testJournal(t, filepath.Join(t.TempDir(), "attempts"))
	cfg := config.Config{Executor: config.ExecutorServices, Services: []string{"reddit_read"}, Profile: l.Profile}
	if code, err := submitLease(context.Background(), coordinator.New("https://unreachable.invalid", "synthetic"), cfg, l, j); err == nil || code != "invalid_lease" {
		t.Fatal("legacy lease authorized provider work")
	}
	pending, err := j.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatal("legacy lease touched execution journal", err)
	}
}

func TestRedditAdmissionRechecksSelectedSessionBeforeAcceptance(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	for _, change := range []string{"deleted", "replaced-session", "made-public"} {
		t.Run(change, func(t *testing.T) {
			p := multiPool(t)
			selected, ok := p.acquireAccount("reddit_read")
			if !ok || selected.id != "one" {
				t.Fatal("fresh account was not selected")
			}
			defer p.finishAccount(selected, "auth_required")
			l := communityOffer(t)
			path := selected.config.RedditSession
			var err error
			switch change {
			case "deleted":
				err = os.Remove(path)
			case "replaced-session":
				err = writePrivateFixture(path, []byte(redditCredential("changed")), 0600)
			case "made-public":
				err = makeFixturePublic(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			var calls, rejects atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body coordinator.Rejection
				if r.URL.Path == "/api/node/v1/jobs/"+l.JobID+"/reject" && json.NewDecoder(r.Body).Decode(&body) == nil && body.Reason == coordinator.RejectNoAccount && body.Attempt == l.Attempt && body.Fence == l.Fence {
					rejects.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()
			client := coordinator.New(server.URL, "synthetic-credential")
			client.HTTP = server.Client()
			j := testJournal(t, filepath.Join(privateTestDir(t), "attempts"))
			c := selected.config
			c.Executor = config.ExecutorServices
			c.Profile = l.Profile
			marker := filepath.Join(privateTestDir(t), "synthetic-provider-called")
			c.Prover = marker + "-helper"
			if err := os.WriteFile(c.Prover, []byte("#!/bin/sh\nprintf called > '"+marker+"'\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
			code, err := submitLease(context.Background(), client, c, l, j)
			if code != "service_unavailable" || err == nil || calls.Load() != 0 || rejects.Load() != 1 {
				t.Fatal("invalid selected session funded or submitted an offer", code, err, calls.Load(), rejects.Load())
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("provider helper executed without valid selected credentials")
			}
			pending, err := j.Pending()
			if err != nil || len(pending) != 0 {
				t.Fatal("locally unaccepted offer became execution uncertainty")
			}
			other, ok := p.acquireAccount("reddit_read")
			if !ok || other.id != "two" {
				t.Fatal("unrelated profile was blocked")
			}
			other.config.Executor = config.ExecutorServices
			other.config.Profile = l.Profile
			if _, err := submitLease(context.Background(), client, other.config, l, j); err == nil || calls.Load() != 0 {
				t.Fatal("local rejection switched accounts or replayed acceptance")
			}
			p.finishAccount(other, "")
		})
	}
}

func TestUnavailableRedditOfferNeverFundsThroughRejection(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	p := poolFixture(t, "reddit_read")
	c := p.config
	c.Executor, c.Profile = config.ExecutorServices, "standard"
	c.Credential, c.NodeID = "synthetic-credential", "synthetic-node"
	c.JournalLimits = attempts.DefaultLimits()
	if err := os.Remove(c.RedditSession); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	var heartbeats, providerReports, rejects atomic.Int32
	l := communityOffer(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if controlRoute(w, r) {
			return
		}
		var body coordinator.Rejection
		if r.URL.Path == "/api/node/v1/jobs/"+l.JobID+"/reject" && json.NewDecoder(r.Body).Decode(&body) == nil && body.Reason == coordinator.RejectNoAccount {
			rejects.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path != "/api/node/v1/heartbeat" {
			providerReports.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var heartbeat coordinator.Heartbeat
		if json.NewDecoder(r.Body).Decode(&heartbeat) != nil || heartbeat.Capacity != 0 || heartbeat.State != "exhausted" {
			t.Error("missing account advertised usable capacity")
		}
		if heartbeats.Add(1) == 1 {
			json.NewEncoder(w).Encode(map[string]any{"leases": []coordinator.Lease{l}})
		} else {
			writer.Close()
			io.WriteString(w, `{"leases":[]}`)
		}
	}))
	defer server.Close()
	c.Coordinator = server.URL
	c.CoordinatorCA = filepath.Join(privateTestDir(t), "synthetic-coordinator-ca.pem")
	if err := writePrivateFixture(c.CoordinatorCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runWithOwner(c, reader) }()
	select {
	case err := <-done:
		if err != nil || providerReports.Load() != 0 || heartbeats.Load() < 2 || rejects.Load() != 1 {
			t.Fatal("blocked offer called acceptance or failure-report HTTP, or was not rejected", err, rejects.Load())
		}
	case <-time.After(10 * time.Second):
		writer.Close()
		t.Fatal("synthetic node did not stop")
	}
}
