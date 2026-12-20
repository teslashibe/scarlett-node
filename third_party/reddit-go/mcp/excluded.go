package mcp

// Excluded enumerates exported methods on *reddit.Client that are
// intentionally not exposed via MCP. Each entry must have a non-empty reason.
//
// The coverage test in mcp_test.go fails if any exported method on *Client is
// neither wrapped by a Tool nor present in this map (or vice-versa: if an
// entry here doesn't correspond to a real method).
//
// When the underlying client gains a new method:
//   - prefer to add an MCP tool for it (see auth.go / posts.go / etc.)
//   - if the method is unsuitable for an agent (internal observability,
//     auth-only helper, etc.), add it here with a reason
var Excluded = map[string]string{
	"EnsureAccessTokenContext": "host-side browser session access-token bootstrap; no content operation",
	"SelfIdentityContext":      "typed native host preflight; identity MCP uses MeContext",
	"RecipientIdentityContext": "typed native destination resolution for a host's delivery contract",
	"PostingContextContext":    "typed native posting snapshot consumed by the host application",
	"ThingInfoContext":         "typed native exact-thing evidence consumed by the host application",
	"VerifyReplyTargetContext": "typed native ancestry validation for the host's delivery contract",
	"CommentContext":           "typed native associated-receipt write consumed by the host application",
	"SubmitPostContext":        "typed native atomic submission consumed by the host application",
	"ComposeMessageContext":    "associated-receipt context form of Compose",
	"ChatIdentityContext":      "context form of ChatWhoAmI",
	"DirectRoomContext":        "native host one-to-one room resolution without membership writes",
	"CreateDirectRoomContext":  "native host staged room creation with a verified receipt",
	"SendDirectMessageContext": "native host staged delivery with a persisted transaction ID",
	"RateLimit":                "internal observability; surfaced via the host application's MCP middleware, not as a callable tool",
	"AuthSnapshot":             "auth-only helper for the host to persist a minted session; not an agent-callable action",
	"HealthCheck":              "host-side liveness probe (chat-aware) for connection status; not an agent-callable action",
	// Existing tools call these context-aware variants directly. The legacy
	// methods remain exported for Go compatibility, but duplicate MCP tools
	// would expose the same operation twice.
	"MeContext":                "context form of Me; reddit_me calls MeContext",
	"PostCommentsContext":      "context form of PostComments; reddit_post_comments calls PostCommentsContext",
	"PostInfoContext":          "context form of PostInfo; Go callers use the public read directly",
	"PostsInfoContext":         "context form of PostsInfo; Go callers use the public read directly",
	"UserAboutContext":         "context form of UserAbout; reddit_user_about calls UserAboutContext",
	"SearchAfter":              "cursor form of Search; Go callers use SearchContext",
	"SearchContext":            "context form of Search with cursor and ordering options",
	"SearchInSubredditAfter":   "cursor form of SearchInSubreddit; Go callers use SearchInSubredditContext",
	"SearchInSubredditContext": "context form of SearchInSubreddit with cursor and ordering options",
	"SubredditHot":             "Go-only public subreddit read",
	"SubredditHotAfter":        "cursor form of SubredditHot; Go-only public subreddit read",
	"SubredditHotContext":      "context form of SubredditHot; Go-only public subreddit read",
	"SubredditNew":             "Go-only public subreddit read",
	"SubredditNewAfter":        "cursor form of SubredditNew; Go-only public subreddit read",
	"SubredditNewContext":      "context form of SubredditNew; Go-only public subreddit read",
	"SubredditTop":             "Go-only public subreddit read",
	"SubredditTopAfter":        "cursor form of SubredditTop; Go-only public subreddit read",
	"SubredditTopContext":      "context form of SubredditTop; Go-only public subreddit read",
	"SubredditRising":          "Go-only public subreddit read",
	"SubredditRisingAfter":     "cursor form of SubredditRising; Go-only public subreddit read",
	"SubredditRisingContext":   "context form of SubredditRising; Go-only public subreddit read",
	// reddit_reply wraps Reply for coverage; ReplyContext is the cancellable
	// form called underneath so outbox/MCP deadlines can abort a hung tunnel.
	"ReplyContext": "context form of Reply; reddit_reply calls ReplyContext",
	// Image upload exposes a single MCP entry point — reddit_submit_image
	// (SubmitImageFromURL). The other helpers are deliberately Go-only:
	// SubmitImage takes an already-uploaded S3 URL (an internal artifact
	// the agent never sees), SubmitImageFromFile / UploadMediaFromFile
	// take a local filesystem path that the agent has no concept of, and
	// UploadMedia takes raw bytes that don't fit through the JSON-RPC
	// tool envelope.
	"SubmitImage":         "internal helper; agent uses SubmitImageFromURL via reddit_submit_image",
	"SubmitImageFromFile": "filesystem path not meaningful to a remote agent; use reddit_submit_image with a URL",
	"UploadMedia":         "raw-bytes API not suitable for JSON-RPC tool envelopes; use reddit_submit_image",
	"UploadMediaFromFile": "filesystem path not meaningful to a remote agent; use reddit_submit_image",
}
