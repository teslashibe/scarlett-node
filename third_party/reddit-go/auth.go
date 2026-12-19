package reddit

import "context"

// Identity holds the authenticated user's basic info from /api/v1/me.
type Identity struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// Me returns the authenticated user's identity.
// Useful for verifying the token is valid.
func (m *Client) Me() (*Identity, error) {
	return m.MeContext(context.Background())
}

// MeContext returns the authenticated user's identity using ctx for its
// outbound request. Callers that serve bounded work (such as MCP tools) must
// use this method so a stalled Reddit endpoint cannot outlive their deadline.
func (m *Client) MeContext(ctx context.Context) (*Identity, error) {
	var raw struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if err := m.oauthGetJSONContext(ctx, "/api/v1/me", &raw); err != nil {
		return nil, err
	}
	return &Identity{Name: raw.Name, ID: raw.ID}, nil
}
