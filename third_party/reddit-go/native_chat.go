package reddit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var nativeMatrixUser = regexp.MustCompile(`^@t2_[a-z0-9]+:reddit\.com$`)
var nativeTransaction = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

func validMatrixRoom(id string) bool {
	return validOpaque(id, 512) && strings.HasPrefix(id, "!") && strings.Contains(id, ":")
}

func (c *Client) ChatIdentityContext(ctx context.Context) (*ChatIdentity, error) {
	var identity ChatIdentity
	if err := c.nativeMatrixJSON(ctx, "/_matrix/client/r0/account/whoami", &identity); err != nil {
		return nil, err
	}
	if !nativeMatrixUser.MatchString(identity.UserID) || identity.IsGuest {
		return nil, inputError("INVALID_CHAT_SELF_IDENTITY")
	}
	return &identity, nil
}

func (c *Client) verifyChatSelf(ctx context.Context, self, recipient string) error {
	if !nativeMatrixUser.MatchString(self) || !nativeMatrixUser.MatchString(recipient) || self == recipient {
		return inputError("INVALID_DIRECT_CHAT_IDENTITIES")
	}
	identity, err := c.ChatIdentityContext(ctx)
	if err != nil {
		return definiteReadError(err)
	}
	if identity.UserID != self {
		return inputError("CHAT_SELF_IDENTITY_MISMATCH")
	}
	return nil
}

// DirectRoomContext verifies a supplied room or resolves one joined room whose
// only active members are the sender and recipient. It never joins or invites.
// A nil result means every joined room was inspected and none matched.
func (c *Client) DirectRoomContext(ctx context.Context, self, recipient, roomID string) (*DirectRoom, error) {
	if err := c.verifyChatSelf(ctx, self, recipient); err != nil {
		return nil, err
	}
	if roomID != "" {
		room, matches, err := c.directRoomMembers(ctx, self, recipient, roomID)
		if err != nil {
			return nil, err
		}
		if !matches {
			return nil, inputError("DIRECT_ROOM_MEMBERSHIP_MISMATCH")
		}
		return room, nil
	}
	var joined struct {
		Rooms *[]string `json:"joined_rooms"`
	}
	if err := c.nativeMatrixJSON(ctx, "/_matrix/client/r0/joined_rooms", &joined); err != nil {
		return nil, err
	}
	if joined.Rooms == nil {
		return nil, inputError("INVALID_JOINED_ROOMS_RESPONSE")
	}
	rooms := append([]string(nil), (*joined.Rooms)...)
	sort.Strings(rooms)
	var found *DirectRoom
	last := ""
	for _, id := range rooms {
		if id == last {
			continue
		}
		last = id
		room, matches, err := c.directRoomMembers(ctx, self, recipient, id)
		if err != nil {
			return nil, err
		}
		if matches {
			if found != nil {
				return nil, inputError("AMBIGUOUS_DIRECT_ROOM")
			}
			found = room
		}
	}
	return found, nil
}

func (c *Client) directRoomMembers(ctx context.Context, self, recipient, roomID string) (*DirectRoom, bool, error) {
	if !validMatrixRoom(roomID) {
		return nil, false, inputError("INVALID_DIRECT_ROOM_ID")
	}
	var raw struct {
		Chunk *[]matrixEvent `json:"chunk"`
	}
	if err := c.nativeMatrixJSON(ctx, "/_matrix/client/r0/rooms/"+url.PathEscape(roomID)+"/members", &raw); err != nil {
		return nil, false, err
	}
	if raw.Chunk == nil {
		return nil, false, inputError("INVALID_ROOM_MEMBERS_RESPONSE")
	}
	room := &DirectRoom{RoomID: roomID, SelfMatrixUserID: self, RecipientMatrixUserID: recipient}
	active := map[string]bool{}
	seen := map[string]bool{}
	for _, event := range *raw.Chunk {
		if event.Type != "m.room.member" || event.RoomID != roomID || event.StateKey == "" || seen[event.StateKey] {
			return nil, false, inputError("INVALID_ROOM_MEMBER")
		}
		seen[event.StateKey] = true
		membership := event.Content.Membership
		switch membership {
		case "join", "invite", "knock", "leave", "ban":
		default:
			return nil, false, inputError("INVALID_ROOM_MEMBERSHIP")
		}
		if membership != "join" && membership != "invite" {
			continue
		}
		if active[event.StateKey] {
			return nil, false, inputError("DUPLICATE_ROOM_MEMBER")
		}
		active[event.StateKey] = true
		switch event.StateKey {
		case self:
			room.SelfMembership = membership
		case recipient:
			room.RecipientMembership = membership
		default:
			return room, false, nil
		}
	}
	return room, len(active) == 2 && room.SelfMembership == "join" && (room.RecipientMembership == "join" || room.RecipientMembership == "invite"), nil
}

// CreateDirectRoomContext creates one room and verifies its member association.
// The caller must persist this receipt before calling SendDirectMessageContext.
func (c *Client) CreateDirectRoomContext(ctx context.Context, self, recipient string) (*DirectRoom, error) {
	if err := c.verifyChatSelf(ctx, self, recipient); err != nil {
		return nil, err
	}
	body, err := c.nativeMatrixWrite(ctx, http.MethodPost, "/_matrix/client/r0/createRoom", matrixCreateRoomRequest{IsDirect: true, Invite: []string{recipient}, Preset: "trusted_private_chat"})
	if err != nil {
		return nil, err
	}
	var result matrixCreateRoomResponse
	if json.Unmarshal(body, &result) != nil || !validMatrixRoom(result.RoomID) {
		return nil, receiptError("MISSING_DIRECT_ROOM_RECEIPT", nil)
	}
	room, matches, err := c.directRoomMembers(ctx, self, recipient, result.RoomID)
	if err != nil {
		return nil, receiptError("DIRECT_ROOM_RECEIPT_UNVERIFIED", err)
	}
	if !matches {
		return nil, receiptError("DIRECT_ROOM_RECEIPT_MISMATCH", nil)
	}
	return room, nil
}

// SendDirectMessageContext sends one text event to an existing verified room.
// TransactionID belongs to the caller's persisted delivery item and is stable
// across process boundaries. This method performs no automatic write retry.
func (c *Client) SendDirectMessageContext(ctx context.Context, input DirectMessageInput) (*WriteReceipt, error) {
	if strings.TrimSpace(input.Body) == "" || len(input.Body) > 40000 || !nativeTransaction.MatchString(input.TransactionID) || !validMatrixRoom(input.RoomID) {
		return nil, inputError("INVALID_DIRECT_MESSAGE")
	}
	room, err := c.DirectRoomContext(ctx, input.SelfMatrixUserID, input.RecipientMatrixUserID, input.RoomID)
	if err != nil {
		return nil, definiteReadError(err)
	}
	if room == nil || input.RoomID == "" {
		return nil, inputError("DIRECT_ROOM_REQUIRED")
	}
	path := "/_matrix/client/r0/rooms/" + url.PathEscape(room.RoomID) + "/send/m.room.message/" + url.PathEscape(input.TransactionID)
	body, err := c.nativeMatrixWrite(ctx, http.MethodPut, path, map[string]string{"msgtype": "m.text", "body": input.Body})
	if err != nil {
		return nil, err
	}
	var result matrixSendResponse
	if json.Unmarshal(body, &result) != nil || !validOpaque(result.EventID, 512) || !strings.HasPrefix(result.EventID, "$") {
		return nil, receiptError("MISSING_CHAT_EVENT_RECEIPT", nil)
	}
	return &WriteReceipt{ExternalID: result.EventID, RoomID: room.RoomID, EventID: result.EventID, TransactionID: input.TransactionID, RecipientMatrixUserID: input.RecipientMatrixUserID}, nil
}
