package worker

import "testing"

func TestReadEvidenceByLoginAndOperation(t *testing.T) {
	id := VerifiedXIdentity{Stamp: "session", ID: "123"}
	w := &xWarm{identity: id}
	a := &xAccount{current: w}
	c := NewXClients()
	c.accounts["path"] = a
	b := &xBinding{sent: 1, next: 1, answer: &xAnswerTap{status: 403, head: []byte(`{"errors":[{"code":64}]}`)}}
	a.observeRead(w, "profile", b, false)
	b.answer = &xAnswerTap{status: 200}
	a.observeRead(w, "search", b, true)
	reads := c.ObservedReads("path", id)
	if reads.Profile.Code != 64 || reads.Search.HTTP != 200 || !reads.Search.Served {
		t.Fatal("mixed operations")
	}
	b.sent++
	a.observeRead(w, "thread", b, false)
	if c.ObservedReads("path", id).Thread.HTTP != 0 {
		t.Fatal("attributed previous response to failing page")
	}
	id.Stamp = "replacement"
	if c.ObservedReads("path", id) != (ProviderReads{}) {
		t.Fatal("stale evidence after reimport")
	}
}
