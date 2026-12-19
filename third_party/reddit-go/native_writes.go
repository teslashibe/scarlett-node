package reddit

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CommentContext verifies exact post/parent ancestry and creates one comment.
// Missing receipt ancestry is completed with a safe read, never another write.
func (c *Client) CommentContext(ctx context.Context, input CommentInput) (*WriteReceipt, error) {
	if strings.TrimSpace(input.Body) == "" || utf8.RuneCountInString(input.Body) > 10000 {
		return nil, inputError("INVALID_COMMENT_BODY")
	}
	self, err := c.SelfIdentityContext(ctx)
	if err != nil {
		return nil, definiteReadError(err)
	}
	target, err := c.VerifyReplyTargetContext(ctx, input.Subreddit, input.PostFullname, input.ParentFullname)
	if err != nil {
		return nil, definiteReadError(err)
	}
	form := url.Values{"api_type": {"json"}, "thing_id": {target.Parent.Fullname}, "text": {input.Body}, "raw_json": {"1"}}
	body, err := c.nativeFormWrite(ctx, "/api/comment", form)
	if err != nil {
		return nil, err
	}
	var result struct {
		JSON struct {
			Data struct {
				Things []redditChild `json:"things"`
			} `json:"data"`
		} `json:"json"`
	}
	if json.Unmarshal(body, &result) != nil || len(result.JSON.Data.Things) != 1 {
		return nil, receiptError("MISSING_COMMENT_RECEIPT", nil)
	}
	child := result.JSON.Data.Things[0]
	var identity struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if child.Kind != "t1" || json.Unmarshal(child.Data, &identity) != nil {
		return nil, receiptError("INVALID_COMMENT_RECEIPT", nil)
	}
	fullname := identity.Name
	if fullname == "" && identity.ID != "" {
		fullname = "t1_" + identity.ID
	}
	if !nativeFullname.MatchString(fullname) || !strings.HasPrefix(fullname, "t1_") || identity.ID != "" && fullname != "t1_"+identity.ID {
		return nil, receiptError("INVALID_COMMENT_RECEIPT", nil)
	}
	comment, parseErr := decodeNativeThing(child, fullname)
	if parseErr != nil {
		comment, err = c.ThingInfoContext(ctx, fullname)
		if err != nil {
			return nil, receiptError("COMMENT_RECEIPT_UNVERIFIED", err)
		}
	}
	if comment.ParentFullname != target.Parent.Fullname || comment.PostFullname != target.Post.Fullname || !strings.EqualFold(comment.Subreddit, target.Post.Subreddit) || comment.Body != input.Body || !strings.EqualFold(comment.Author, self.Username) {
		return nil, receiptError("COMMENT_RECEIPT_MISMATCH", nil)
	}
	return &WriteReceipt{Fullname: fullname, ExternalID: strings.TrimPrefix(fullname, "t1_"), URL: nativeReceiptURL(comment.Subreddit, comment.PostFullname, fullname), ParentFullname: comment.ParentFullname, PostFullname: comment.PostFullname, Subreddit: comment.Subreddit}, nil
}

// SubmitPostContext submits all options in one provider write. It never sets
// flair, NSFW or spoiler through a second write after creating the post.
func (c *Client) SubmitPostContext(ctx context.Context, input PostInput) (*WriteReceipt, error) {
	if !nativeName.MatchString(input.Subreddit) || strings.TrimSpace(input.Title) == "" || utf8.RuneCountInString(input.Title) > 300 || utf8.RuneCountInString(input.Body) > 40000 || len(input.FlairID) > 128 || utf8.RuneCountInString(input.FlairText) > 64 {
		return nil, inputError("INVALID_POST_INPUT")
	}
	switch input.Kind {
	case "self":
		if input.URL != "" {
			return nil, inputError("SELF_POST_URL_NOT_ALLOWED")
		}
	case "link":
		u, err := url.Parse(input.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || input.Body != "" {
			return nil, inputError("INVALID_LINK_POST")
		}
	default:
		return nil, inputError("UNSUPPORTED_POST_KIND")
	}
	self, err := c.SelfIdentityContext(ctx)
	if err != nil {
		return nil, definiteReadError(err)
	}
	form := url.Values{"api_type": {"json"}, "sr": {input.Subreddit}, "kind": {input.Kind}, "title": {input.Title}, "nsfw": {strconv.FormatBool(input.NSFW)}, "spoiler": {strconv.FormatBool(input.Spoiler)}, "sendreplies": {strconv.FormatBool(input.SendReplies)}, "resubmit": {"true"}, "raw_json": {"1"}}
	if input.Kind == "self" {
		form.Set("text", input.Body)
	} else {
		form.Set("url", input.URL)
	}
	if input.FlairID != "" {
		form.Set("flair_id", input.FlairID)
	}
	if input.FlairText != "" {
		form.Set("flair_text", input.FlairText)
	}
	body, err := c.nativeFormWrite(ctx, "/api/submit", form)
	if err != nil {
		return nil, err
	}
	var result struct {
		JSON struct {
			Data struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				URL  string `json:"url"`
			} `json:"data"`
		} `json:"json"`
	}
	if json.Unmarshal(body, &result) != nil {
		return nil, receiptError("INVALID_POST_RECEIPT", nil)
	}
	r := result.JSON.Data
	fullname := r.Name
	if fullname == "" && r.ID != "" {
		fullname = "t3_" + r.ID
	}
	if !nativeFullname.MatchString(fullname) || !strings.HasPrefix(fullname, "t3_") || r.ID != "" && fullname != "t3_"+r.ID {
		return nil, receiptError("MISSING_POST_RECEIPT", nil)
	}
	post, err := c.ThingInfoContext(ctx, fullname)
	if err != nil {
		return nil, receiptError("POST_RECEIPT_UNVERIFIED", err)
	}
	if !strings.EqualFold(post.Subreddit, input.Subreddit) || post.Title != input.Title || !strings.EqualFold(post.Author, self.Username) || post.IsSelf == nil || *post.IsSelf != (input.Kind == "self") || input.Kind == "self" && post.Body != input.Body || input.Kind == "link" && post.URL != input.URL || post.NSFW == nil || *post.NSFW != input.NSFW || post.Spoiler == nil || *post.Spoiler != input.Spoiler || post.SendReplies == nil || *post.SendReplies != input.SendReplies || input.FlairID != "" && post.FlairID != input.FlairID || input.FlairText != "" && post.FlairText != input.FlairText {
		return nil, receiptError("POST_RECEIPT_MISMATCH", nil)
	}
	return &WriteReceipt{Fullname: fullname, ExternalID: strings.TrimPrefix(fullname, "t3_"), URL: nativeReceiptURL(post.Subreddit, fullname, ""), PostFullname: fullname, Subreddit: post.Subreddit}, nil
}

// Receipt URLs use the verified identities, never a provider-supplied URL.
func nativeReceiptURL(subreddit, postFullname, commentFullname string) string {
	if !nativeName.MatchString(subreddit) || !nativeFullname.MatchString(postFullname) || !strings.HasPrefix(postFullname, "t3_") {
		return ""
	}
	path := wwwBaseURL + "/r/" + subreddit + "/comments/" + strings.TrimPrefix(postFullname, "t3_") + "/"
	if commentFullname != "" {
		if !nativeFullname.MatchString(commentFullname) || !strings.HasPrefix(commentFullname, "t1_") {
			return ""
		}
		path += "_/" + strings.TrimPrefix(commentFullname, "t1_") + "/"
	}
	return path
}

// ComposeMessageContext sends one legacy PM and requires a provider-associated
// message receipt. Reddit often returns no receipt; that outcome is uncertain.
// Campaign DMs should use the staged Matrix create/send methods.
func (c *Client) ComposeMessageContext(ctx context.Context, to, subject, message string) (*WriteReceipt, error) {
	if !nativeName.MatchString(to) || strings.TrimSpace(subject) == "" || utf8.RuneCountInString(subject) > 100 || strings.TrimSpace(message) == "" || utf8.RuneCountInString(message) > 10000 {
		return nil, inputError("INVALID_PRIVATE_MESSAGE")
	}
	self, err := c.SelfIdentityContext(ctx)
	if err != nil {
		return nil, definiteReadError(err)
	}
	form := url.Values{"api_type": {"json"}, "to": {to}, "subject": {subject}, "text": {message}, "raw_json": {"1"}}
	body, err := c.nativeFormWrite(ctx, "/api/compose", form)
	if err != nil {
		return nil, err
	}
	var result struct {
		JSON struct {
			Data struct {
				Things []redditChild `json:"things"`
			} `json:"data"`
		} `json:"json"`
	}
	if json.Unmarshal(body, &result) != nil || len(result.JSON.Data.Things) != 1 {
		return nil, receiptError("MISSING_PRIVATE_MESSAGE_RECEIPT", nil)
	}
	child := result.JSON.Data.Things[0]
	var raw rawMessage
	if child.Kind != "t4" || json.Unmarshal(child.Data, &raw) != nil || raw.Name != "t4_"+raw.ID || !validOpaque(raw.ID, 64) || !strings.EqualFold(raw.Author, self.Username) || !strings.EqualFold(raw.Dest, to) || raw.Subject != subject || raw.Body != message {
		return nil, receiptError("PRIVATE_MESSAGE_RECEIPT_MISMATCH", nil)
	}
	return &WriteReceipt{Fullname: raw.Name, ExternalID: raw.ID}, nil
}
