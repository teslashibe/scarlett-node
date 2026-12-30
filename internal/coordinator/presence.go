package coordinator

import (
	"context"
	"time"
)

const AvailabilityInterval = 250 * time.Millisecond

const GoodbyeTimeout = time.Second

type Availability struct {
	Version  string          `json:"version"`
	NodeID   string          `json:"node_id"`
	Profile  string          `json:"profile"`
	State    string          `json:"state"`
	Bid      int64           `json:"bid"`
	Capacity int             `json:"capacity"`
	Services []ServiceHealth `json:"services,omitempty"`
}

func AvailabilityOf(h Heartbeat) Availability {
	return Availability{Version: h.Version, NodeID: h.NodeID, Profile: h.Profile, State: h.State, Bid: h.Bid, Capacity: h.Capacity, Services: h.Services}
}

func (c *Client) Availability(ctx context.Context, a Availability) error {
	if c.stats != nil {
		c.stats.availabilityPosts.Add(1)
	}
	_, err := c.Post(ctx, "/api/node/v1/availability", a, nil)
	return err
}

const (
	GoodbyeStop = "stop"

	GoodbyeQuit = "quit"

	GoodbyeSignal = "signal"

	GoodbyeUpdate = "update"

	GoodbyeSleep = "sleep"
)

type Goodbye struct {
	Version string `json:"version"`
	NodeID  string `json:"node_id"`
	Reason  string `json:"reason"`
}

func (c *Client) Goodbye(ctx context.Context, nodeID, reason string) error {
	if c.stats != nil {
		c.stats.goodbyes.Add(1)
	}
	_, err := c.Post(ctx, "/api/node/v1/goodbye", Goodbye{Version: Version, NodeID: nodeID, Reason: reason}, nil)
	return err
}
