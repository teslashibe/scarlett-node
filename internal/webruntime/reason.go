package webruntime

import (
	"errors"
)

type Reason string

const (
	ReasonDisabled              Reason = "disabled"
	ReasonWebUnavailable        Reason = "web_unavailable"
	ReasonMemoryLow             Reason = "memory_low"
	ReasonDiskLow               Reason = "disk_low"
	ReasonRuntimeMissing        Reason = "runtime_missing"
	ReasonRuntimeInvalid        Reason = "runtime_invalid"
	ReasonBrowserDownloading    Reason = "browser_downloading"
	ReasonBrowserDownloadFailed Reason = "browser_download_failed"
	ReasonBrowserInvalid        Reason = "browser_invalid"
	ReasonDepsMissing           Reason = "deps_missing"
	ReasonSandboxUnavailable    Reason = "sandbox_unavailable"
	ReasonHelperFailed          Reason = "helper_failed"
)

var ErrUnavailable = errors.New("web browser unavailable")

type Error struct {
	Reason Reason
	what   string
}

func (e *Error) Error() string {
	if e.what == "" {
		return "web browser unavailable: " + string(e.Reason)
	}
	return "web browser unavailable: " + string(e.Reason) + ": " + e.what
}
func (e *Error) Unwrap() error { return ErrUnavailable }

func fail(reason Reason, what string) error { return &Error{Reason: reason, what: what} }

func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}
