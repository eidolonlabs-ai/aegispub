package ratelimit

import "testing"

func TestKeyedLimiter(t *testing.T) {
	k := NewPerMinute(60, 3)
	for i := 0; i < 3; i++ {
		if !k.Allow("a.example") {
			t.Fatalf("request %d within burst was denied", i)
		}
	}
	if k.Allow("a.example") {
		t.Fatal("request beyond burst should be denied")
	}
	if !k.Allow("b.example") {
		t.Fatal("keys must be limited independently")
	}
	var disabled *Keyed = NewPerMinute(0, 0)
	if !disabled.Allow("x") {
		t.Fatal("disabled limiter must allow")
	}
}
