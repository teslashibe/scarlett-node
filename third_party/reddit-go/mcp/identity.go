package mcp

import (
	"context"

	"github.com/teslashibe/mcptool"
	reddit "github.com/teslashibe/reddit-go"
)

// MeInput is the typed input for reddit_me. It takes no arguments.
type MeInput struct{}

func me(ctx context.Context, c *reddit.Client, _ MeInput) (any, error) {
	return c.MeContext(ctx)
}

var identityTools = []mcptool.Tool{
	mcptool.Define[*reddit.Client, MeInput](
		"reddit_me",
		"Return the authenticated user's identity (username and ID); use to verify the token is valid",
		"Me",
		me,
	),
}
