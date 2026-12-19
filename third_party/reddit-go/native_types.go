package reddit

import (
	"encoding/json"
	"fmt"
	"time"
)

// AccountIdentity is a provider-resolved canonical Reddit account.
type AccountIdentity struct {
	Fullname string `json:"fullname"`
	Username string `json:"username"`
}

// PostingContext contains the current account's view of all posting sources.
// A failed source read fails the operation; zero values never mean not loaded.
type PostingContext struct {
	Metadata     SubredditMetadata `json:"metadata"`
	Rules        []SubredditRule   `json:"rules"`
	SiteRules    []string          `json:"site_rules"`
	Requirements PostRequirements  `json:"requirements"`
	Flairs       []PostFlair       `json:"flairs"`
}

type SubredditMetadata struct {
	Fullname       string `json:"fullname"`
	Name           string `json:"name"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	SubmissionType string `json:"submission_type"`
	SubredditType  string `json:"subreddit_type"`
	NSFW           bool   `json:"nsfw"`
	AllowImages    bool   `json:"allow_images"`
	AllowVideos    bool   `json:"allow_videos"`
	AllowPolls     bool   `json:"allow_polls"`
	CanSubmit      *bool  `json:"can_submit"`
	IsBanned       bool   `json:"is_banned"`
	IsContributor  bool   `json:"is_contributor"`
}

type PostRequirements struct {
	TitleTextMinLength      *int            `json:"title_text_min_length"`
	TitleTextMaxLength      *int            `json:"title_text_max_length"`
	BodyTextMinLength       *int            `json:"body_text_min_length"`
	BodyTextMaxLength       *int            `json:"body_text_max_length"`
	BodyRestrictionPolicy   string          `json:"body_restriction_policy"`
	IsFlairRequired         bool            `json:"is_flair_required"`
	TitleRequiredStrings    []string        `json:"title_required_strings"`
	TitleBlacklistedStrings []string        `json:"title_blacklisted_strings"`
	BodyRequiredStrings     []string        `json:"body_required_strings"`
	BodyBlacklistedStrings  []string        `json:"body_blacklisted_strings"`
	DomainBlacklist         []string        `json:"domain_blacklist"`
	DomainWhitelist         []string        `json:"domain_whitelist"`
	Raw                     json.RawMessage `json:"raw"`
}

type PostFlair struct {
	ID           string `json:"id"`
	Text         string `json:"text"`
	TextEditable bool   `json:"text_editable"`
	ModOnly      bool   `json:"mod_only"`
}

type ThingInfo struct {
	Fullname       string `json:"fullname"`
	Kind           string `json:"kind"`
	Subreddit      string `json:"subreddit"`
	ParentFullname string `json:"parent_fullname,omitempty"`
	PostFullname   string `json:"post_fullname"`
	Title          string `json:"title,omitempty"`
	Body           string `json:"body,omitempty"`
	URL            string `json:"url,omitempty"`
	Permalink      string `json:"permalink,omitempty"`
	Author         string `json:"author"`
	Locked         bool   `json:"locked"`
	Archived       bool   `json:"archived"`
	Removed        bool   `json:"removed"`
	IsSelf         *bool  `json:"is_self,omitempty"`
	NSFW           *bool  `json:"nsfw,omitempty"`
	Spoiler        *bool  `json:"spoiler,omitempty"`
	SendReplies    *bool  `json:"send_replies,omitempty"`
	FlairID        string `json:"flair_id,omitempty"`
	FlairText      string `json:"flair_text,omitempty"`
}

type ReplyTarget struct {
	Post   ThingInfo `json:"post"`
	Parent ThingInfo `json:"parent"`
}

type CommentInput struct {
	Subreddit      string `json:"subreddit"`
	PostFullname   string `json:"post_fullname"`
	ParentFullname string `json:"parent_fullname"`
	Body           string `json:"body"`
}

// PostInput is one self or link submission, including flags sent atomically.
type PostInput struct {
	Subreddit   string `json:"subreddit"`
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	Body        string `json:"body,omitempty"`
	URL         string `json:"url,omitempty"`
	FlairID     string `json:"flair_id,omitempty"`
	FlairText   string `json:"flair_text,omitempty"`
	NSFW        bool   `json:"nsfw"`
	Spoiler     bool   `json:"spoiler"`
	SendReplies bool   `json:"send_replies"`
}

type DirectRoom struct {
	RoomID                string `json:"room_id"`
	SelfMatrixUserID      string `json:"self_matrix_user_id"`
	RecipientMatrixUserID string `json:"recipient_matrix_user_id"`
	SelfMembership        string `json:"self_membership"`
	RecipientMembership   string `json:"recipient_membership"`
}

type DirectMessageInput struct {
	RoomID                string `json:"room_id"`
	SelfMatrixUserID      string `json:"self_matrix_user_id"`
	RecipientMatrixUserID string `json:"recipient_matrix_user_id"`
	TransactionID         string `json:"transaction_id"`
	Body                  string `json:"body"`
}

// WriteReceipt is returned only after a nonempty provider receipt is associated
// with the submitted target. It is not proof of visibility or recipient delivery.
type WriteReceipt struct {
	Fullname              string `json:"fullname,omitempty"`
	ExternalID            string `json:"external_id"`
	URL                   string `json:"url,omitempty"`
	ParentFullname        string `json:"parent_fullname,omitempty"`
	PostFullname          string `json:"post_fullname,omitempty"`
	Subreddit             string `json:"subreddit,omitempty"`
	RoomID                string `json:"room_id,omitempty"`
	EventID               string `json:"event_id,omitempty"`
	TransactionID         string `json:"transaction_id,omitempty"`
	RecipientMatrixUserID string `json:"recipient_matrix_user_id,omitempty"`
}

// WriteError separates explicit provider rejection from a dispatched write
// whose result cannot be proved. Uncertain writes must not be retried blindly.
type WriteError struct {
	Uncertain bool      `json:"uncertain"`
	Code      string    `json:"code"`
	Status    int       `json:"status,omitempty"`
	RetryAt   time.Time `json:"retry_at,omitempty"`
	Cause     error     `json:"-"`
}

func (e *WriteError) Error() string {
	return fmt.Sprintf("reddit: %s (status %d, uncertain %t)", e.Code, e.Status, e.Uncertain)
}

func (e *WriteError) Unwrap() error { return e.Cause }
