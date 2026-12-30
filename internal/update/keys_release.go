//go:build !rehearsal

package update

func rehearsalTrust() (Trust, bool, error) { return Trust{}, false, nil }
