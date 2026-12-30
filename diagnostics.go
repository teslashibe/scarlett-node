package main

import (
	"context"
	"encoding/json"
	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

func beginLeaseDiagnostics(store *diagnostics.Store, l coordinator.Lease) *diagnostics.Attempt {
	meta := diagnostics.Metadata{
		ID:        (attempts.Record{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence}).Key(),
		Operation: "other", ProofMode: "none",
	}
	if l.ServiceType == "web" {
		meta.Operation, meta.Pages, meta.ProofMode = "scrape", 1, "relay"
		if l.WebRequest != nil && l.WebRequest.Mode == "browser" {
			meta.ProofMode = "browser"
		}
	}
	if l.ServiceType == "reddit_read" && l.RedditRequest != nil {
		switch l.RedditRequest.Operation {
		case "search":
			meta.Operation = "reddit_search"
		case "subreddit_search":
			meta.Operation = "reddit_subreddit_search"
		case "post_info":
			meta.Operation = "reddit_post"
		case "post_comments":
			meta.Operation = "reddit_comments"
		case "subreddit_listing":
			meta.Operation = "reddit_listing"
		}
		meta.Pages = 1
		if len(l.RedditPayload) <= 65536 {
			var plan struct {
				Exchanges []json.RawMessage `json:"exchanges"`
				ProofMode string            `json:"proof_mode"`
			}
			if json.Unmarshal(l.RedditPayload, &plan) == nil {
				meta.Pages = max(1, min(coordinator.MaxXSearchPages, len(plan.Exchanges)))
				if plan.ProofMode == "relay" {
					meta.ProofMode = "relay"
				}
			}
		}
	}
	if l.ServiceType == "x_read" && l.XRequest != nil {
		switch l.XRequest.Operation {
		case "search":
			meta.Operation, meta.Pages = "search", max(0, min(coordinator.MaxXSearchPages, l.XRequest.Pages))
		case "profile", "post", "thread":
			meta.Operation, meta.Pages = l.XRequest.Operation, 1
		}
		if len(l.XPayload) <= 65536 {
			var mode struct {
				ProofMode string `json:"proof_mode"`
			}
			if json.Unmarshal(l.XPayload, &mode) == nil && mode.ProofMode == "relay" {
				meta.ProofMode = "relay"
			}
		}
	}
	return store.Begin(meta)
}

func diagnosticOutcome(ctx context.Context, code string, err error) string {
	if ctx.Err() != nil {
		return "cancelled"
	}
	if err != nil {
		return "error"
	}
	if code != "" {
		return code
	}
	return "success"
}
