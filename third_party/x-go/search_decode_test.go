package x

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// All fixtures in this file are completely synthetic: no real account names,
// handles, post text or numeric identifiers appear anywhere.

const syntheticCurrentSearchPayload = `{
  "data": {
    "search_by_raw_query": {
      "__typename": "SearchByRawQuery",
      "metadata": {"scribe_config": {"page": "synthetic_search"}},
      "search_timeline": {
        "timeline": {
          "id": "synthetic-timeline-id",
          "responseObjects": {"feedbackActions": []},
          "instructions": [
            {
              "type": "TimelineClearCache",
              "unknown_instruction_flag": true
            },
            {
              "type": "TimelineShowAlert",
              "alertType": "NewTweets",
              "usersResults": [{"unexpected_shape": 42}]
            },
            {
              "type": "TimelineAddEntries",
              "entries": [
                {
                  "entryId": "tweet-1001",
                  "sortIndex": 9001,
                  "clientEventInfo": {"component": "result"},
                  "content": {
                    "entryType": "TimelineTimelineItem",
                    "__typename": "TimelineTimelineItem",
                    "unknownContentField": {"nested": [1, 2, 3]},
                    "itemContent": {
                      "itemType": "TimelineTweet",
                      "__typename": "TimelineTweet",
                      "grok_analysis_button": {"enabled": true},
                      "user_results": {"result": "unexpected-scalar-ignored-for-tweet-item"},
                      "list": "unexpected-list-scalar-ignored",
                      "tweet_results": {
                        "result": {
                          "__typename": "Tweet",
                          "rest_id": "1001",
                          "content_disclosure": {"ai_generated": false},
                          "core": {
                            "user_results": {
                              "result": {
                                "__typename": "User",
                                "rest_id": "2001",
                                "is_blue_verified": false,
                                "core": {
                                  "screen_name": "synthetic_author_alpha",
                                  "name": "Synthetic Author Alpha",
                                  "created_at": "Mon Jan 01 00:00:00 +0000 2024"
                                },
                                "legacy": {
                                  "followers_count": 12
                                },
                                "unknown_profile_extension": {"tier": "none"}
                              }
                            }
                          },
                          "views": {"count": 42, "state": "EnabledWithCount"},
                          "legacy": {
                            "conversation_id_str": "1001",
                            "created_at": "Mon Jan 01 12:00:00 +0000 2024",
                            "full_text": "synthetic search post alpha",
                            "lang": "en",
                            "favorite_count": 3,
                            "retweet_count": 1,
                            "reply_count": 0,
                            "quote_count": 0,
                            "bookmark_count": 0,
                            "entities": {
                              "hashtags": [{"text": "synthetic"}],
                              "user_mentions": [],
                              "urls": []
                            }
                          }
                        }
                      }
                    }
                  }
                },
                {
                  "entryId": "user-module-ignored",
                  "sortIndex": "9000",
                  "content": {
                    "entryType": "TimelineTimelineItem",
                    "itemContent": {
                      "itemType": "TimelineUser",
                      "user_results": {"result": {"legacy": {"followers_count": "not-an-int"}}},
                      "list": {"member_count": "not-an-int"}
                    }
                  }
                },
                {
                  "entryId": "tombstone-1002",
                  "sortIndex": "8999",
                  "content": {
                    "entryType": "TimelineTimelineItem",
                    "itemContent": {
                      "itemType": "TimelineTweet",
                      "tweet_results": {
                        "result": {
                          "__typename": "TweetTombstone",
                          "tombstone": {"text": "synthetic unavailable entry"}
                        }
                      }
                    }
                  }
                },
                {
                  "entryId": "module-1003",
                  "sortIndex": "8998",
                  "content": {
                    "entryType": "TimelineTimelineModule",
                    "items": [
                      {"item": {"itemContent": {"itemType": "TimelineTrend", "list": "ignored"}}},
                      {
                        "item": {
                          "itemContent": {
                            "itemType": "TimelineTweet",
                            "tweet_results": {
                              "result": {
                                "__typename": "TweetWithVisibilityResults",
                                "tweet": {
                                  "__typename": "Tweet",
                                  "rest_id": "1003",
                                  "core": {"user_results": {"result": "unexpected-author-shape"}},
                                  "views": {"count": "7", "state": "EnabledWithCount"},
                                  "legacy": {
                                    "conversation_id_str": "1003",
                                    "full_text": "synthetic search post beta",
                                    "lang": "en"
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    ]
                  }
                },
                {
                  "entryId": "cursor-top-1",
                  "content": {
                    "entryType": "TimelineTimelineCursor",
                    "cursorType": "Top",
                    "value": "synthetic-top-cursor"
                  }
                },
                {
                  "entryId": "cursor-bottom-1",
                  "content": {
                    "entryType": "TimelineTimelineCursor",
                    "cursorType": "Bottom",
                    "value": "synthetic-bottom-cursor"
                  }
                }
              ]
            }
          ]
        }
      }
    }
  },
  "errors": [
    {
      "message": "Synthetic partial unavailable quote",
      "code": "GRAPHQL_PARTIAL_FIELD",
      "kind": "NonFatal",
      "path": ["search_by_raw_query", "search_timeline", "timeline", "instructions", 2, "entries", 0],
      "extensions": {"code": "NON_FATAL_QUOTE", "kind": "NonFatal", "extra": [1, 2]}
    }
  ]
}`

func newSyntheticSearchClient(status int, body string) *Client {
	return &Client{
		queryIDs: map[string]string{"SearchTimeline": "synthetic-qid"},
		features: map[string]bool{"synthetic_feature": true},
		pacing:   &RequestPacing{},
		httpClient: &http.Client{
			Transport: observerFixtureTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		},
	}
}

func TestSearchTweetsPageToleratesCurrentShapeAndUnknownFields(t *testing.T) {
	c := newSyntheticSearchClient(http.StatusOK, syntheticCurrentSearchPayload)
	var decodeBegun, decodeDone, decodeFailed bool
	ctx := WithDecodeObserver(context.Background(), func() func(bool) {
		decodeBegun = true
		return func(failed bool) { decodeDone, decodeFailed = true, failed }
	})

	page, err := c.SearchTweetsPage(ctx, "synthetic", 20, "", WithSearchType(SearchLatest))
	if err != nil {
		t.Fatalf("SearchTweetsPage failed: %v", err)
	}
	if !decodeBegun || !decodeDone || decodeFailed {
		t.Fatalf("decode observer state: begun=%v done=%v failed=%v", decodeBegun, decodeDone, decodeFailed)
	}
	if len(page.Tweets) != 2 {
		t.Fatalf("decoded %d posts, want 2", len(page.Tweets))
	}
	if page.Tweets[0].ID != "1001" || page.Tweets[0].AuthorScreenName != "synthetic_author_alpha" || page.Tweets[0].ViewCount != 42 || !page.Tweets[0].ViewCountKnown {
		t.Fatalf("unexpected first post: %+v", page.Tweets[0])
	}
	if page.Tweets[1].ID != "1003" || page.Tweets[1].Text != "synthetic search post beta" || page.Tweets[1].ViewCount != 7 {
		t.Fatalf("unexpected second post: %+v", page.Tweets[1])
	}
	if page.Coverage.Dropped != 1 {
		t.Fatalf("dropped %d tombstones, want 1", page.Coverage.Dropped)
	}
	if !page.HasNext || page.NextCursor != "synthetic-bottom-cursor" {
		t.Fatalf("cursor = %q (hasNext=%v), want synthetic-bottom-cursor", page.NextCursor, page.HasNext)
	}

	parsed, err := ParseSearchTimeline([]byte(syntheticCurrentSearchPayload))
	if err != nil || len(parsed.Tweets) != 2 || parsed.NextCursor != "synthetic-bottom-cursor" {
		t.Fatalf("ParseSearchTimeline mismatch: len=%d cursor=%q err=%v", len(parsed.Tweets), parsed.NextCursor, err)
	}
}

func TestSearchTweetsPageFailsWithNamedPathWhenRequiredFieldMissing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		wantPath string
	}{
		{
			name:     "missing search_by_raw_query",
			body:     `{"data":{"unrelated":{}}}`,
			wantPath: "data.search_by_raw_query",
		},
		{
			name:     "missing search_timeline",
			body:     `{"data":{"search_by_raw_query":{}}}`,
			wantPath: "data.search_by_raw_query.search_timeline",
		},
		{
			name:     "missing timeline instructions in empty search_timeline",
			body:     `{"data":{"search_by_raw_query":{"search_timeline":{}}}}`,
			wantPath: "data.search_by_raw_query.search_timeline.timeline.instructions",
		},
		{
			name:     "missing instructions inside timeline",
			body:     `{"data":{"search_by_raw_query":{"search_timeline":{"timeline":{"id":"synthetic"}}}}}`,
			wantPath: "data.search_by_raw_query.search_timeline.timeline.instructions",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newSyntheticSearchClient(http.StatusOK, tc.body)
			var decodeBegun, decodeFailed bool
			ctx := WithDecodeObserver(context.Background(), func() func(bool) {
				decodeBegun = true
				return func(failed bool) { decodeFailed = failed }
			})
			_, err := c.SearchTweetsPage(ctx, "synthetic", 20, "", WithSearchType(SearchLatest))
			if err == nil || !errors.Is(err, ErrRequestFailed) || !strings.Contains(err.Error(), tc.wantPath) {
				t.Fatalf("err = %v, want ErrRequestFailed naming %q", err, tc.wantPath)
			}
			if !decodeBegun || !decodeFailed {
				t.Fatalf("decode observer did not record HTTP 200 missing-field failure: begun=%v failed=%v", decodeBegun, decodeFailed)
			}
		})
	}
}

func TestCode64AndDenySuspendedUsersClassifyAsSuspendedAndSkipDecodeOnHTTP403(t *testing.T) {
	c403 := newSyntheticSearchClient(http.StatusForbidden, `{"errors":[{"code":64,"message":"Your account is suspended and is not permitted to access this feature."}]}`)
	var decodeBegun bool
	ctx := WithDecodeObserver(context.Background(), func() func(bool) {
		decodeBegun = true
		return func(bool) {}
	})
	_, err := c403.SearchTweetsPage(ctx, "synthetic", 20, "", WithSearchType(SearchLatest))
	if !errors.Is(err, ErrSuspended) {
		t.Fatalf("HTTP 403 code 64 err = %v, want ErrSuspended", err)
	}
	if decodeBegun {
		t.Fatal("HTTP 403 refusal falsely entered response_decode observer")
	}

	cGate := newSyntheticSearchClient(http.StatusOK, `{"data":{"search_by_raw_query":{"search_timeline":{}}},"errors":[{"kind":"Validation","message":"InvalidArgument: ProductDisabled: Closed gate stopped execution of the pipeline (LatestTabSrpDenySuspendedUsers)","path":["search_by_raw_query","search_timeline","timeline"]}]}`)
	_, gateErr := cGate.SearchTweetsPage(context.Background(), "synthetic", 20, "", WithSearchType(SearchLatest))
	if !errors.Is(gateErr, ErrSuspended) {
		t.Fatalf("DenySuspendedUsers gate err = %v, want ErrSuspended", gateErr)
	}
}
