package coordinator

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
)

const NodeRelease = "0.1.31"

const (
	NodeVersionHeader        = "Scarlett-Node-Version"
	NodeLatestVersionHeader  = "Scarlett-Node-Latest-Version"
	NodeMinimumVersionHeader = "Scarlett-Node-Minimum-Version"
	NodeUpdateRequiredHeader = "Scarlett-Node-Update-Required"
)

type ReleaseNotice struct {
	Latest   string
	Minimum  string
	Required bool
}

func (n ReleaseNotice) UpdateAvailable() bool {
	return n.Latest != "" && CompareVersions(n.Latest, NodeRelease) > 0
}

type releaseState struct {
	mu     sync.Mutex
	notice ReleaseNotice
}

func (c *Client) Release() (ReleaseNotice, bool) {
	if c == nil || c.release == nil {
		return ReleaseNotice{}, false
	}
	c.release.mu.Lock()
	defer c.release.mu.Unlock()
	return c.release.notice, c.release.notice.Latest != ""
}

func (c *Client) observeRelease(h http.Header) {
	if c.release == nil || h == nil {
		return
	}
	latest := h.Get(NodeLatestVersionHeader)
	if !ValidVersion(latest) {
		return
	}
	notice := ReleaseNotice{Latest: latest}
	if minimum := h.Get(NodeMinimumVersionHeader); ValidVersion(minimum) {
		notice.Minimum = minimum
	}
	notice.Required = strings.EqualFold(h.Get(NodeUpdateRequiredHeader), "true")
	c.release.mu.Lock()
	c.release.notice = notice
	c.release.mu.Unlock()
}

func ValidVersion(s string) bool {
	_, _, ok := parseVersion(s)
	return ok
}

func parseVersion(s string) ([3]int, []string, bool) {
	var core [3]int
	if s == "" || len(s) > 64 {
		return core, nil, false
	}
	main, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(main, ".")
	if len(parts) != 3 {
		return core, nil, false
	}
	for i, p := range parts {
		if !numericIdentifier(p) || len(p) > 9 {
			return core, nil, false
		}
		core[i], _ = strconv.Atoi(p)
	}
	if !hasPre {
		return core, nil, true
	}
	ids := strings.Split(pre, ".")
	for _, id := range ids {
		if id == "" || strings.Trim(id, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-") != "" || allDigits(id) && !numericIdentifier(id) {
			return core, nil, false
		}
	}
	return core, ids, true
}

func allDigits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

func numericIdentifier(s string) bool { return allDigits(s) && (s == "0" || s[0] != '0') }

func CompareVersions(a, b string) int {
	ac, ap, aok := parseVersion(a)
	bc, bp, bok := parseVersion(b)
	switch {
	case !aok && !bok:
		return 0
	case !aok:
		return -1
	case !bok:
		return 1
	}
	for i := range ac {
		if ac[i] != bc[i] {
			if ac[i] < bc[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ap) == 0 && len(bp) == 0:
		return 0
	case len(ap) == 0:
		return 1
	case len(bp) == 0:
		return -1
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		x, y := ap[i], bp[i]
		xn, yn := allDigits(x), allDigits(y)
		var c int
		switch {
		case xn && yn && len(x) != len(y):
			c = len(x) - len(y)
		case xn && !yn:
			c = -1
		case !xn && yn:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c < 0 {
			return -1
		}
		if c > 0 {
			return 1
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	}
	return 0
}
