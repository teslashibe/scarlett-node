package reddit

import "errors"

var ErrRateLimited = errors.New("reddit: rate limited")

// Resource errors distinguish a forbidden/missing target from expired auth.
var ErrResourceDenied = errors.New("reddit: resource denied")
var ErrResourceNotFound = errors.New("reddit: resource not found")

// ErrUnauthorized is returned when a provider rejects the access credential,
// including HTTP 401 and Matrix M_UNKNOWN_TOKEN. Native HTTP 403 represents
// resource denial. Browser token_v2 cookies are exchanged for an access token.
// Credential renewal does not authorize replaying an uncertain content write.
var ErrUnauthorized = errors.New("reddit: unauthorized (token expired or invalid)")

// errTwoFactor backs ErrTwoFactorRequired (defined in login.go).
var errTwoFactor = errors.New("reddit: two-factor code required (retry Login with OTP)")

// ErrRecaptchaRequired is returned by Login when no reCAPTCHA Enterprise token
// was supplied (neither LoginParams.RecaptchaToken nor RecaptchaProvider).
// Reddit's login endpoint rejects credential POSTs without one.
var ErrRecaptchaRequired = errors.New("reddit: reCAPTCHA token required (set LoginParams.RecaptchaToken or RecaptchaProvider)")
