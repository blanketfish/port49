package livecert

import "testing"

func TestSettledNeedsTwoEqualLooks(t *testing.T) {
	s := NewSettled([]byte("in use"))
	if s.Seen([]byte("in use")) {
		t.Fatal("the content in use was reported")
	}
	if s.Seen([]byte("new")) {
		t.Fatal("reported at the first look")
	}
	if s.Seen([]byte("new, and more")) {
		t.Fatal("reported while it was still being written")
	}
	if s.Seen([]byte("new")) {
		t.Fatal("two looks that read different bytes in between count as settled")
	}
	if !s.Seen([]byte("new")) {
		t.Fatal("not reported at the second equal look")
	}
}

func TestSettledSaysAChangeOnce(t *testing.T) {
	s := NewSettled(nil)
	s.Seen([]byte("one"))
	if !s.Seen([]byte("one")) {
		t.Fatal("not reported")
	}
	for range 3 {
		if s.Seen([]byte("one")) {
			t.Fatal("reported twice")
		}
	}
	s.Seen([]byte("two"))
	if !s.Seen([]byte("two")) {
		t.Fatal("a second change is not reported")
	}
	// A change that goes back before it settles is nothing.
	s.Seen([]byte("three"))
	if s.Seen([]byte("two")) || s.Seen([]byte("two")) {
		t.Fatal("content that returned to the one in use was reported")
	}
}
