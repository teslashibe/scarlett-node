package x

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const xDateFormat = "Mon Jan 02 15:04:05 +0000 2006"

// ---------------------------------------------------------------------------
// GraphQL envelope
// ---------------------------------------------------------------------------

type gqlResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []gqlError      `json:"errors"`
}

// gqlErrorCode decodes X's numeric error codes whether X sends an integer, a
// numeric string, null or a symbolic string code.
type gqlErrorCode int

func (c *gqlErrorCode) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		*c = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err == nil {
		*c = gqlErrorCode(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if parsed, pErr := strconv.Atoi(strings.TrimSpace(s)); pErr == nil {
			*c = gqlErrorCode(parsed)
		} else {
			*c = 0
		}
		return nil
	}
	*c = 0
	return nil
}

// laxString decodes a JSON string or number into string, ignoring unexpected
// non-scalar shapes so unknown error metadata cannot break envelope decoding.
type laxString string

func (s *laxString) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		*s = ""
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		*s = laxString(str)
		return nil
	}
	var num json.Number
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		*s = laxString(num.String())
		return nil
	}
	*s = ""
	return nil
}

type gqlError struct {
	Message laxString    `json:"message"`
	Code    gqlErrorCode `json:"code"`
	// Kind is X's error kind ("NonFatal", "Permissions", "Validation", ...).
	Kind laxString `json:"kind"`
	// Path is the GraphQL path the error belongs to; a path longer than the
	// root field points inside the data (for example an unavailable quoted
	// post), not at the operation itself.
	Path       []json.RawMessage `json:"path"`
	Extensions struct {
		Code gqlErrorCode `json:"code"`
		Kind laxString    `json:"kind"`
	} `json:"extensions"`
}

func (e *gqlError) UnmarshalJSON(b []byte) error {
	type rawErr struct {
		Message    laxString       `json:"message"`
		Code       gqlErrorCode    `json:"code"`
		Kind       laxString       `json:"kind"`
		Path       json.RawMessage `json:"path"`
		Extensions json.RawMessage `json:"extensions"`
	}
	var raw rawErr
	if json.Unmarshal(b, &raw) != nil {
		*e = gqlError{}
		return nil
	}
	e.Message = raw.Message
	e.Code = raw.Code
	e.Kind = raw.Kind
	if len(raw.Path) > 0 {
		_ = json.Unmarshal(raw.Path, &e.Path)
	}
	if len(raw.Extensions) > 0 {
		_ = json.Unmarshal(raw.Extensions, &e.Extensions)
	}
	return nil
}

// code returns X's numeric error code, from extensions when the top level
// omits it.
func (e gqlError) code() int {
	if e.Code != 0 {
		return int(e.Code)
	}
	return int(e.Extensions.Code)
}

// partial reports whether the error concerns part of the data (kind NonFatal,
// or a path below the root field) rather than the operation as a whole.
// Account search-gate errors (DenySuspendedUsers) apply to the whole search
// even when X attaches the timeline field path.
func (e gqlError) partial() bool {
	if strings.Contains(string(e.Message), "DenySuspendedUsers") {
		return false
	}
	return strings.EqualFold(string(e.Kind), "NonFatal") || strings.EqualFold(string(e.Extensions.Kind), "NonFatal") || len(e.Path) > 1
}

// ---------------------------------------------------------------------------
// Timeline instruction shapes
// ---------------------------------------------------------------------------

type timelineData struct {
	Timeline struct {
		Instructions []timelineInstruction `json:"instructions"`
	} `json:"timeline"`
}

type timelineInstruction struct {
	Type    string          `json:"type"`
	Entries []timelineEntry `json:"entries"`
	Entry   *timelineEntry  `json:"entry"`

	// Direction is set on TimelineTerminateTimeline instructions.
	Direction string `json:"direction"`
}

type timelineEntry struct {
	EntryID   string       `json:"entryId"`
	SortIndex string       `json:"sortIndex"`
	Content   entryContent `json:"content"`
}

type entryContent struct {
	EntryType   string       `json:"entryType"`
	Typename    string       `json:"__typename"`
	ItemContent *itemContent `json:"itemContent"`
	Items       []struct {
		Item struct {
			ItemContent itemContent `json:"itemContent"`
		} `json:"item"`
	} `json:"items"`
	CursorType string `json:"cursorType"`
	Value      string `json:"value"`
}

type itemContent struct {
	ItemType     string       `json:"itemType"`
	TweetResults *tweetResult `json:"tweet_results"`
	UserResults  *userResult  `json:"user_results"`
	List         *listObj     `json:"list"`
}

type tweetResult struct {
	Result json.RawMessage `json:"result"`
}

type userResult struct {
	Result userObj `json:"result"`
}

// ---------------------------------------------------------------------------
// Tweet object (from tweet_results.result)
// ---------------------------------------------------------------------------

type tweetObj struct {
	Typename string    `json:"__typename"`
	RestID   laxString `json:"rest_id"`
	Tweet    *tweetObj `json:"tweet"`
	Core     struct {
		UserResults struct {
			Result json.RawMessage `json:"result"`
		} `json:"user_results"`
	} `json:"core"`
	Legacy             tweetLegacy  `json:"legacy"`
	Views              tweetViews   `json:"views"`
	QuotedStatusResult *tweetResult `json:"quoted_status_result"`
	NoteTweet          *noteTweet   `json:"note_tweet"`
}

func (r tweetResult) tweet() (Tweet, bool, error) {
	if len(r.Result) == 0 || string(r.Result) == "null" {
		return Tweet{}, false, nil
	}
	var head struct {
		Typename laxString `json:"__typename"`
	}
	if err := json.Unmarshal(r.Result, &head); err != nil {
		return Tweet{}, false, fmt.Errorf("%w: decoding tweet result: %v", ErrRequestFailed, err)
	}
	switch string(head.Typename) {
	case "TweetTombstone", "TweetUnavailable":
		return Tweet{}, false, nil
	}
	var o tweetObj
	if err := json.Unmarshal(r.Result, &o); err != nil {
		return Tweet{}, false, fmt.Errorf("%w: decoding tweet result: %v", ErrRequestFailed, err)
	}
	t := toTweet(o)
	if t.ID == "" {
		return Tweet{}, false, nil
	}
	t.Raw = &RawTweetEnvelope{
		SchemaVersion: 1,
		Provider:      "x_graphql",
		Result:        append(json.RawMessage(nil), r.Result...),
	}
	return t, true, nil
}

type tweetViews struct {
	Count laxString `json:"count"`
	State laxString `json:"state"`
}

type noteTweet struct {
	NoteTweetResults struct {
		Result struct {
			Text string `json:"text"`
		} `json:"result"`
	} `json:"note_tweet_results"`
}

type tweetLegacy struct {
	FullText              string            `json:"full_text"`
	FavoriteCount         int               `json:"favorite_count"`
	RetweetCount          int               `json:"retweet_count"`
	ReplyCount            int               `json:"reply_count"`
	QuoteCount            int               `json:"quote_count"`
	BookmarkCount         int               `json:"bookmark_count"`
	ConversationIDStr     string            `json:"conversation_id_str"`
	InReplyToStatusIDStr  string            `json:"in_reply_to_status_id_str"`
	Lang                  string            `json:"lang"`
	CreatedAt             string            `json:"created_at"`
	Entities              tweetEntities     `json:"entities"`
	ExtendedEntities      *extendedEntities `json:"extended_entities"`
	RetweetedStatusResult *tweetResult      `json:"retweeted_status_result"`
	IsQuoteStatus         bool              `json:"is_quote_status"`
	QuotedStatusIDStr     string            `json:"quoted_status_id_str"`
	// Viewer flags; read only by GetPostState, never by toTweet.
	Favorited  *bool `json:"favorited"`
	Retweeted  *bool `json:"retweeted"`
	Bookmarked *bool `json:"bookmarked"`
}

type tweetEntities struct {
	Hashtags     []hashtagEntity `json:"hashtags"`
	UserMentions []mentionEntity `json:"user_mentions"`
	URLs         []urlEntity     `json:"urls"`
	Media        []mediaEntity   `json:"media"`
}

type extendedEntities struct {
	Media []mediaEntity `json:"media"`
}

type hashtagEntity struct {
	Text string `json:"text"`
}

type mentionEntity struct {
	ScreenName string `json:"screen_name"`
}

type urlEntity struct {
	ExpandedURL string `json:"expanded_url"`
}

type mediaEntity struct {
	MediaURLHTTPS string `json:"media_url_https"`
}

// ---------------------------------------------------------------------------
// User object (from user_results.result)
// ---------------------------------------------------------------------------

type userObj struct {
	Typename       string     `json:"__typename"`
	RestID         string     `json:"rest_id"`
	Legacy         userLegacy `json:"legacy"`
	IsBlueVerified bool       `json:"is_blue_verified"`
	Core           *userCore  `json:"core"`
	Avatar         *struct {
		ImageURL string `json:"image_url"`
	} `json:"avatar"`
	Location *struct {
		Location string `json:"location"`
	} `json:"location"`
	ProfileBio *struct {
		Description string `json:"description"`
	} `json:"profile_bio"`
}

type userCore struct {
	ScreenName string `json:"screen_name"`
	Name       string `json:"name"`
	CreatedAt  string `json:"created_at"`
}

type userLegacy struct {
	ScreenName           string        `json:"screen_name"`
	Name                 string        `json:"name"`
	Description          string        `json:"description"`
	Location             string        `json:"location"`
	URL                  string        `json:"url"`
	FollowersCount       *int          `json:"followers_count"`
	FriendsCount         int           `json:"friends_count"`
	StatusesCount        int           `json:"statuses_count"`
	ListedCount          int           `json:"listed_count"`
	Verified             bool          `json:"verified"`
	CreatedAt            string        `json:"created_at"`
	ProfileImageURLHTTPS string        `json:"profile_image_url_https"`
	ProfileBannerURL     string        `json:"profile_banner_url"`
	PinnedTweetIDsStr    []string      `json:"pinned_tweet_ids_str"`
	Entities             *userEntities `json:"entities"`
}

type userEntities struct {
	URL *struct {
		URLs []urlEntity `json:"urls"`
	} `json:"url"`
}

// ---------------------------------------------------------------------------
// Converters
// ---------------------------------------------------------------------------

func toUser(o userObj) User {
	u := User{
		ID:              o.RestID,
		ScreenName:      o.Legacy.ScreenName,
		Name:            o.Legacy.Name,
		Description:     o.Legacy.Description,
		Location:        o.Legacy.Location,
		ProfileImageURL: o.Legacy.ProfileImageURLHTTPS,
		BannerURL:       o.Legacy.ProfileBannerURL,
		FollowingCount:  o.Legacy.FriendsCount,
		TweetCount:      o.Legacy.StatusesCount,
		ListedCount:     o.Legacy.ListedCount,
		Verified:        o.Legacy.Verified,
		IsBlueVerified:  o.IsBlueVerified,
		PinnedTweetIDs:  o.Legacy.PinnedTweetIDsStr,
	}

	if o.Legacy.FollowersCount != nil {
		u.FollowersCount = *o.Legacy.FollowersCount
	}

	// X has moved core profile fields out of legacy into top-level objects.
	// Prefer the new locations, fall back to legacy for older responses.
	if o.Core != nil {
		if o.Core.ScreenName != "" {
			u.ScreenName = o.Core.ScreenName
		}
		if o.Core.Name != "" {
			u.Name = o.Core.Name
		}
		if o.Core.CreatedAt != "" {
			if t, err := time.Parse(xDateFormat, o.Core.CreatedAt); err == nil {
				u.CreatedAt = t
			}
		}
	}
	if u.CreatedAt.IsZero() && o.Legacy.CreatedAt != "" {
		if t, err := time.Parse(xDateFormat, o.Legacy.CreatedAt); err == nil {
			u.CreatedAt = t
		}
	}

	if o.Avatar != nil && o.Avatar.ImageURL != "" {
		u.ProfileImageURL = o.Avatar.ImageURL
	}
	if o.Location != nil && o.Location.Location != "" {
		u.Location = o.Location.Location
	}
	if o.ProfileBio != nil && o.ProfileBio.Description != "" {
		u.Description = o.ProfileBio.Description
	}

	if o.Legacy.Entities != nil && o.Legacy.Entities.URL != nil {
		for _, eu := range o.Legacy.Entities.URL.URLs {
			if eu.ExpandedURL != "" {
				u.URL = eu.ExpandedURL
				break
			}
		}
	}
	if u.URL == "" {
		u.URL = o.Legacy.URL
	}

	return u
}

func toTweet(o tweetObj) Tweet {
	// Handle TweetWithVisibilityResults wrapper
	if o.Typename == "TweetWithVisibilityResults" {
		if o.Tweet == nil {
			return Tweet{}
		}
		o = *o.Tweet
	}

	t := Tweet{
		ID:             string(o.RestID),
		ConversationID: o.Legacy.ConversationIDStr,
		Text:           o.Legacy.FullText,
		LikeCount:      o.Legacy.FavoriteCount,
		RetweetCount:   o.Legacy.RetweetCount,
		ReplyCount:     o.Legacy.ReplyCount,
		QuoteCount:     o.Legacy.QuoteCount,
		BookmarkCount:  o.Legacy.BookmarkCount,
		Language:       o.Legacy.Lang,
		InReplyToID:    o.Legacy.InReplyToStatusIDStr,
		IsQuote:        o.Legacy.IsQuoteStatus,
		QuotedTweetID:  o.Legacy.QuotedStatusIDStr,
	}

	if o.Legacy.InReplyToStatusIDStr != "" {
		t.IsReply = true
	}
	if o.Legacy.RetweetedStatusResult != nil {
		t.IsRetweet = true
	}

	// Use note tweet text if available (long tweets)
	if o.NoteTweet != nil && o.NoteTweet.NoteTweetResults.Result.Text != "" {
		t.Text = o.NoteTweet.NoteTweetResults.Result.Text
	}

	if o.Views.Count != "" {
		if v, err := strconv.Atoi(string(o.Views.Count)); err == nil {
			t.ViewCount = v
			t.ViewCountKnown = true
		}
	}

	if o.Legacy.CreatedAt != "" {
		if parsed, err := time.Parse(xDateFormat, o.Legacy.CreatedAt); err == nil {
			t.CreatedAt = parsed
		}
	}

	// Author from core.user_results: decode best-effort so unknown or omitted
	// author sub-fields never reject a post whose rest_id and legacy text exist.
	var authorObj userObj
	if len(o.Core.UserResults.Result) > 0 && string(o.Core.UserResults.Result) != "null" {
		_ = json.Unmarshal(o.Core.UserResults.Result, &authorObj)
	}
	author := toUser(authorObj)
	t.AuthorID = author.ID
	t.AuthorScreenName = author.ScreenName
	t.AuthorName = author.Name
	if n := authorObj.Legacy.FollowersCount; n != nil {
		followers := *n
		t.AuthorFollowersCount = &followers
	}

	for _, h := range o.Legacy.Entities.Hashtags {
		t.Hashtags = append(t.Hashtags, h.Text)
	}
	for _, m := range o.Legacy.Entities.UserMentions {
		t.MentionedUsers = append(t.MentionedUsers, m.ScreenName)
	}
	for _, u := range o.Legacy.Entities.URLs {
		t.URLs = append(t.URLs, u.ExpandedURL)
	}

	// Prefer extended_entities for media (includes all media in multi-photo)
	if o.Legacy.ExtendedEntities != nil {
		for _, m := range o.Legacy.ExtendedEntities.Media {
			t.MediaURLs = append(t.MediaURLs, m.MediaURLHTTPS)
		}
	} else {
		for _, m := range o.Legacy.Entities.Media {
			t.MediaURLs = append(t.MediaURLs, m.MediaURLHTTPS)
		}
	}

	return t
}

// ---------------------------------------------------------------------------
// Timeline instruction parsers
// ---------------------------------------------------------------------------

// parseTweetPage extracts tweets and cursor from a timeline instruction response.
// timelineKey is the JSON path segment to reach the timeline object,
// e.g. "home.home_timeline_urt" or "search_by_raw_query.search_timeline".
// Only tweet_results and Bottom cursors are decoded; unrelated entry types,
// modules (users, lists, trends, alerts) and unknown fields are ignored.
func parseTweetPage(raw json.RawMessage, timelineKey string) (TweetPage, error) {
	rawInstructions, instPath, err := extractRawInstructions(raw, timelineKey)
	if err != nil {
		return TweetPage{}, err
	}

	type tweetOnlyItemContent struct {
		TweetResults *tweetResult `json:"tweet_results"`
	}
	type tweetOnlyContent struct {
		ItemContent json.RawMessage   `json:"itemContent"`
		Items       []json.RawMessage `json:"items"`
		CursorType  laxString         `json:"cursorType"`
		Value       laxString         `json:"value"`
	}

	var page TweetPage
	for idx, rawInst := range rawInstructions {
		var inst struct {
			Entries []json.RawMessage `json:"entries"`
			Entry   json.RawMessage   `json:"entry"`
		}
		if err := json.Unmarshal(rawInst, &inst); err != nil {
			return TweetPage{}, fmt.Errorf("%w: decoding %s[%d]: %v", ErrRequestFailed, instPath, idx, err)
		}
		rawEntries := inst.Entries
		if presentJSON(inst.Entry) {
			rawEntries = append(rawEntries, inst.Entry)
		}
		for _, rawEntry := range rawEntries {
			var entry struct {
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(rawEntry, &entry) != nil || !presentJSON(entry.Content) {
				continue
			}
			var content tweetOnlyContent
			if json.Unmarshal(entry.Content, &content) != nil {
				continue
			}
			if presentJSON(content.ItemContent) {
				var ic tweetOnlyItemContent
				if json.Unmarshal(content.ItemContent, &ic) == nil && ic.TweetResults != nil {
					tweet, ok, err := ic.TweetResults.tweet()
					if err != nil {
						return TweetPage{}, err
					}
					if ok {
						if tweet.ID != "" {
							page.Tweets = append(page.Tweets, tweet)
						}
					} else {
						page.Coverage.Dropped++
					}
				}
			}
			if string(content.CursorType) == "Bottom" && string(content.Value) != "" {
				page.NextCursor = string(content.Value)
				page.HasNext = true
			}
			// Module entries (e.g. search results grouped in modules)
			for _, rawItem := range content.Items {
				var mod struct {
					Item struct {
						ItemContent tweetOnlyItemContent `json:"itemContent"`
					} `json:"item"`
				}
				if json.Unmarshal(rawItem, &mod) != nil || mod.Item.ItemContent.TweetResults == nil {
					continue
				}
				tw, ok, err := mod.Item.ItemContent.TweetResults.tweet()
				if err != nil {
					return TweetPage{}, err
				}
				if ok {
					page.Tweets = append(page.Tweets, tw)
				} else {
					page.Coverage.Dropped++
				}
			}
		}
	}

	page.Coverage.End = pageEnd(len(page.Tweets), page.Coverage.Dropped, page.NextCursor)
	return page, nil
}

// parseUserPage extracts users and cursor from a timeline instruction response.
func parseUserPage(raw json.RawMessage, timelineKey string) (UserPage, error) {
	instructions, err := extractInstructions(raw, timelineKey)
	if err != nil {
		return UserPage{}, err
	}

	var page UserPage
	for _, inst := range instructions {
		entries := inst.Entries
		if inst.Entry != nil {
			entries = append(entries, *inst.Entry)
		}
		for _, entry := range entries {
			if user, ok := extractUserFromEntry(entry); ok {
				if user.ID != "" {
					page.Users = append(page.Users, user)
				} else {
					page.Coverage.Dropped++
				}
			}
			if entry.Content.CursorType == "Bottom" && entry.Content.Value != "" {
				page.NextCursor = entry.Content.Value
				page.HasNext = true
			}
			// Module entries: users grouped in a module (for example a
			// follower list split into modules); earlier releases dropped them.
			for _, item := range entry.Content.Items {
				if item.Item.ItemContent.UserResults == nil {
					continue
				}
				if user := toUser(item.Item.ItemContent.UserResults.Result); user.ID != "" {
					page.Users = append(page.Users, user)
				} else {
					page.Coverage.Dropped++
				}
			}
		}
	}

	page.Coverage.End = pageEnd(len(page.Users), page.Coverage.Dropped, page.NextCursor)
	return page, nil
}

func extractTweetFromEntry(entry timelineEntry) (Tweet, bool, error) {
	ic := entry.Content.ItemContent
	if ic == nil || ic.TweetResults == nil {
		return Tweet{}, false, nil
	}
	return ic.TweetResults.tweet()
}

func extractUserFromEntry(entry timelineEntry) (User, bool) {
	ic := entry.Content.ItemContent
	if ic == nil || ic.UserResults == nil {
		return User{}, false
	}
	return toUser(ic.UserResults.Result), true
}

// extractRawInstructions navigates the nested JSON to reach the timeline
// instructions array, failing with the exact missing path when a required
// container or instructions array is absent.
func extractRawInstructions(raw json.RawMessage, timelineKey string) ([]json.RawMessage, string, error) {
	if !presentJSON(raw) {
		return nil, "", fmt.Errorf("%w: missing required field %q", ErrRequestFailed, "data")
	}
	current := raw
	parts := strings.Split(timelineKey, ".")

	for i, part := range parts {
		path := "data." + strings.Join(parts[:i+1], ".")
		var m map[string]json.RawMessage
		if err := json.Unmarshal(current, &m); err != nil {
			return nil, "", fmt.Errorf("%w: decoding %q: %v", ErrRequestFailed, "data."+strings.Join(parts[:i], "."), err)
		}
		next, ok := m[part]
		if !ok || !presentJSON(next) {
			return nil, "", fmt.Errorf("%w: missing required field %q", ErrRequestFailed, path)
		}
		current = next
	}

	basePath := "data." + timelineKey
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(current, &obj); err != nil {
		return nil, "", fmt.Errorf("%w: decoding %q: %v", ErrRequestFailed, basePath, err)
	}
	if rawTL, hasTL := obj["timeline"]; hasTL && presentJSON(rawTL) {
		tlPath := basePath + ".timeline"
		var tl map[string]json.RawMessage
		if err := json.Unmarshal(rawTL, &tl); err != nil {
			return nil, "", fmt.Errorf("%w: decoding %q: %v", ErrRequestFailed, tlPath, err)
		}
		rawInst, hasInst := tl["instructions"]
		instPath := tlPath + ".instructions"
		if !hasInst || !presentJSON(rawInst) {
			return nil, "", fmt.Errorf("%w: missing required field %q", ErrRequestFailed, instPath)
		}
		var list []json.RawMessage
		if err := json.Unmarshal(rawInst, &list); err != nil {
			return nil, "", fmt.Errorf("%w: decoding %q: %v", ErrRequestFailed, instPath, err)
		}
		return list, instPath, nil
	}
	if rawInst, hasInst := obj["instructions"]; hasInst && presentJSON(rawInst) {
		instPath := basePath + ".instructions"
		var list []json.RawMessage
		if err := json.Unmarshal(rawInst, &list); err != nil {
			return nil, "", fmt.Errorf("%w: decoding %q: %v", ErrRequestFailed, instPath, err)
		}
		return list, instPath, nil
	}
	return nil, "", fmt.Errorf("%w: missing required field %q", ErrRequestFailed, basePath+".timeline.instructions")
}

// extractInstructions navigates the nested JSON to reach the timeline
// instructions array. The timelineKey uses dot-separated path segments.
func extractInstructions(raw json.RawMessage, timelineKey string) ([]timelineInstruction, error) {
	rawList, instPath, err := extractRawInstructions(raw, timelineKey)
	if err != nil {
		return nil, err
	}
	out := make([]timelineInstruction, 0, len(rawList))
	for i, item := range rawList {
		var inst timelineInstruction
		if err := json.Unmarshal(item, &inst); err != nil {
			return nil, fmt.Errorf("%w: decoding %s[%d]: %v", ErrRequestFailed, instPath, i, err)
		}
		out = append(out, inst)
	}
	return out, nil
}
