package reddit

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"unicode"
)

func canonicalAccount(id, username string) (*AccountIdentity, error) {
	id = "t2_" + strings.TrimPrefix(id, "t2_")
	if !nativeFullname.MatchString(id) || !strings.HasPrefix(id, "t2_") || !nativeName.MatchString(username) {
		return nil, inputError("INVALID_ACCOUNT_IDENTITY")
	}
	return &AccountIdentity{Fullname: id, Username: username}, nil
}

func (c *Client) SelfIdentityContext(ctx context.Context) (*AccountIdentity, error) {
	var raw struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.nativeOAuthJSON(ctx, "/api/v1/me", &raw); err != nil {
		return nil, err
	}
	return canonicalAccount(raw.ID, raw.Name)
}

func (c *Client) RecipientIdentityContext(ctx context.Context, username string) (*AccountIdentity, error) {
	username = strings.TrimPrefix(username, "u/")
	if !nativeName.MatchString(username) {
		return nil, inputError("INVALID_RECIPIENT_USERNAME")
	}
	var raw struct {
		Data struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Suspended bool   `json:"is_suspended"`
		} `json:"data"`
	}
	if err := c.nativeOAuthJSON(ctx, "/user/"+url.PathEscape(username)+"/about.json?raw_json=1", &raw); err != nil {
		return nil, err
	}
	if raw.Data.Suspended || !strings.EqualFold(raw.Data.Name, username) {
		return nil, inputError("RECIPIENT_UNAVAILABLE")
	}
	return canonicalAccount(raw.Data.ID, raw.Data.Name)
}

// PostingContextContext loads metadata, rules, requirements and flair using the
// same authenticated session. It reports any missing source as a read failure.
func (c *Client) PostingContextContext(ctx context.Context, subreddit string) (*PostingContext, error) {
	if !nativeName.MatchString(subreddit) {
		return nil, inputError("INVALID_SUBREDDIT")
	}
	root := "/r/" + url.PathEscape(subreddit)
	var about struct {
		Kind string `json:"kind"`
		Data struct {
			ID             string `json:"id"`
			Name           string `json:"name"`
			DisplayName    string `json:"display_name"`
			Title          string `json:"title"`
			Description    string `json:"public_description"`
			SubmissionType string `json:"submission_type"`
			SubredditType  string `json:"subreddit_type"`
			NSFW           bool   `json:"over18"`
			AllowImages    bool   `json:"allow_images"`
			AllowVideos    bool   `json:"allow_videos"`
			AllowPolls     bool   `json:"allow_polls"`
			CanSubmit      *bool  `json:"can_submit"`
			IsBanned       bool   `json:"user_is_banned"`
			IsContributor  bool   `json:"user_is_contributor"`
		} `json:"data"`
	}
	if err := c.nativeOAuthJSON(ctx, root+"/about.json?raw_json=1", &about); err != nil {
		return nil, err
	}
	a := about.Data
	if about.Kind != "t5" || !nativeFullname.MatchString(a.Name) || !strings.HasPrefix(a.Name, "t5_") || a.Name != "t5_"+a.ID || !strings.EqualFold(a.DisplayName, subreddit) {
		return nil, inputError("INVALID_SUBREDDIT_METADATA")
	}
	out := &PostingContext{Metadata: SubredditMetadata{Fullname: a.Name, Name: a.DisplayName, Title: a.Title, Description: a.Description, SubmissionType: a.SubmissionType, SubredditType: a.SubredditType, NSFW: a.NSFW, AllowImages: a.AllowImages, AllowVideos: a.AllowVideos, AllowPolls: a.AllowPolls, CanSubmit: a.CanSubmit, IsBanned: a.IsBanned, IsContributor: a.IsContributor}}
	var rulesRaw json.RawMessage
	if err := c.nativeOAuthJSON(ctx, root+"/about/rules.json?raw_json=1", &rulesRaw); err != nil {
		return nil, err
	}
	var rules rawSubredditRules
	var fields map[string]json.RawMessage
	if json.Unmarshal(rulesRaw, &fields) != nil || fields["rules"] == nil || string(fields["rules"]) == "null" || json.Unmarshal(rulesRaw, &rules) != nil {
		return nil, inputError("INVALID_SUBREDDIT_RULES")
	}
	r := rules.toSubredditRules()
	out.Rules = r.Rules
	out.SiteRules = r.SiteRules
	var requirements json.RawMessage
	if err := c.nativeOAuthJSON(ctx, root+"/api/v1/subreddit/post_requirements?raw_json=1", &requirements); err != nil {
		return nil, err
	}
	if len(requirements) == 0 || requirements[0] != '{' || json.Unmarshal(requirements, &out.Requirements) != nil {
		return nil, inputError("INVALID_POST_REQUIREMENTS")
	}
	out.Requirements.Raw = append(json.RawMessage(nil), requirements...)
	var flairs json.RawMessage
	if err := c.nativeOAuthJSON(ctx, root+"/api/link_flair_v2?raw_json=1", &flairs); err != nil {
		return nil, err
	}
	if len(flairs) == 0 || flairs[0] != '[' || json.Unmarshal(flairs, &out.Flairs) != nil {
		return nil, inputError("INVALID_POST_FLAIRS")
	}
	for _, flair := range out.Flairs {
		if !validOpaque(flair.ID, 128) {
			return nil, inputError("INVALID_POST_FLAIR")
		}
	}
	return out, nil
}

func (c *Client) ThingInfoContext(ctx context.Context, fullname string) (*ThingInfo, error) {
	if !nativeFullname.MatchString(fullname) || !(strings.HasPrefix(fullname, "t1_") || strings.HasPrefix(fullname, "t3_")) {
		return nil, inputError("INVALID_THING_FULLNAME")
	}
	var listing struct {
		Kind string `json:"kind"`
		Data struct {
			Children []redditChild `json:"children"`
		} `json:"data"`
	}
	if err := c.nativeOAuthJSON(ctx, "/api/info?id="+url.QueryEscape(fullname)+"&raw_json=1", &listing); err != nil {
		return nil, err
	}
	if listing.Kind != "Listing" || listing.Data.Children == nil {
		return nil, inputError("INVALID_THING_RESPONSE")
	}
	if len(listing.Data.Children) == 0 {
		return nil, &WriteError{Code: "THING_NOT_FOUND", Cause: ErrResourceNotFound}
	}
	if len(listing.Data.Children) != 1 {
		return nil, inputError("UNRELATED_THING_RESPONSE")
	}
	return decodeNativeThing(listing.Data.Children[0], fullname)
}

func decodeNativeThing(child redditChild, expected string) (*ThingInfo, error) {
	var raw struct {
		ID                string          `json:"id"`
		Name              string          `json:"name"`
		Subreddit         string          `json:"subreddit"`
		ParentID          string          `json:"parent_id"`
		LinkID            string          `json:"link_id"`
		Title             string          `json:"title"`
		Body              string          `json:"body"`
		SelfText          string          `json:"selftext"`
		URL               string          `json:"url"`
		Permalink         string          `json:"permalink"`
		Author            string          `json:"author"`
		Locked            bool            `json:"locked"`
		Archived          bool            `json:"archived"`
		Removed           bool            `json:"removed"`
		BannedBy          json.RawMessage `json:"banned_by"`
		RemovedByCategory string          `json:"removed_by_category"`
		IsSelf            *bool           `json:"is_self"`
		NSFW              *bool           `json:"over_18"`
		Spoiler           *bool           `json:"spoiler"`
		SendReplies       *bool           `json:"send_replies"`
		FlairID           string          `json:"link_flair_template_id"`
		FlairText         string          `json:"link_flair_text"`
	}
	if json.Unmarshal(child.Data, &raw) != nil || child.Kind != strings.SplitN(expected, "_", 2)[0] || raw.Name != expected || raw.Name != child.Kind+"_"+raw.ID || !nativeName.MatchString(raw.Subreddit) {
		return nil, inputError("UNRELATED_THING_RESPONSE")
	}
	out := &ThingInfo{Fullname: raw.Name, Kind: child.Kind, Subreddit: raw.Subreddit, ParentFullname: raw.ParentID, PostFullname: raw.LinkID, Title: raw.Title, Body: raw.Body, URL: raw.URL, Permalink: raw.Permalink, Author: raw.Author, Locked: raw.Locked, Archived: raw.Archived, Removed: raw.Removed || raw.RemovedByCategory != "" || len(raw.BannedBy) > 0 && string(raw.BannedBy) != "null" && string(raw.BannedBy) != "false"}
	out.IsSelf = raw.IsSelf
	out.NSFW = raw.NSFW
	out.Spoiler = raw.Spoiler
	out.SendReplies = raw.SendReplies
	out.FlairID = raw.FlairID
	out.FlairText = raw.FlairText
	if child.Kind == "t3" {
		out.PostFullname = raw.Name
		out.Body = raw.SelfText
	} else if !strings.HasPrefix(raw.LinkID, "t3_") || !nativeFullname.MatchString(raw.LinkID) || !nativeFullname.MatchString(raw.ParentID) || !(strings.HasPrefix(raw.ParentID, "t1_") || raw.ParentID == raw.LinkID) {
		return nil, inputError("INVALID_COMMENT_ANCESTRY")
	}
	return out, nil
}

func (c *Client) VerifyReplyTargetContext(ctx context.Context, subreddit, postFullname, parentFullname string) (*ReplyTarget, error) {
	if !nativeName.MatchString(subreddit) || !strings.HasPrefix(postFullname, "t3_") {
		return nil, inputError("INVALID_REPLY_TARGET")
	}
	if parentFullname == "" {
		parentFullname = postFullname
	}
	post, err := c.ThingInfoContext(ctx, postFullname)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(post.Subreddit, subreddit) || post.Locked || post.Archived || post.Removed {
		return nil, inputError("POST_UNAVAILABLE_FOR_REPLY")
	}
	parent := post
	if parentFullname != postFullname {
		if !strings.HasPrefix(parentFullname, "t1_") {
			return nil, inputError("INVALID_REPLY_PARENT")
		}
		parent, err = c.ThingInfoContext(ctx, parentFullname)
		if err != nil {
			return nil, err
		}
		if parent.PostFullname != postFullname || !strings.EqualFold(parent.Subreddit, post.Subreddit) || parent.Locked || parent.Archived || parent.Removed {
			return nil, inputError("REPLY_PARENT_MISMATCH")
		}
	}
	return &ReplyTarget{Post: *post, Parent: *parent}, nil
}

func validOpaque(value string, max int) bool {
	if value == "" || len(value) > max {
		return false
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
