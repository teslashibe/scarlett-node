package webruntime

import "strconv"

const (
	PinnedVersion = "155.0.8059.39"
	PinnedMajor   = 155

	Engine = "scrapling/0.4.15+scarlett.2"
)

func UserAgent(goos string, major int) string {
	platform := map[string]string{
		"darwin":  "Macintosh; Intel Mac OS X 10_15_7",
		"windows": "Windows NT 10.0; Win64; x64",
		"linux":   "X11; Linux x86_64",
	}[goos]
	if platform == "" || major < 1 {
		return ""
	}
	return "Mozilla/5.0 (" + platform + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + strconv.Itoa(major) + ".0.0.0 Safari/537.36"
}
