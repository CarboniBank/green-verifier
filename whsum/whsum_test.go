package whsum

import (
	"math"
	"testing"
)

func TestTheSumsNeverWrap(t *testing.T) {
	if _, ok := Add(math.MaxInt64, 1); ok {
		t.Error("MaxInt64 + 1 answered")
	}
	if _, ok := Add(-1, 5); ok {
		t.Error("a negative operand answered")
	}
	if s, ok := Sum(1, 2, 3); !ok || s != 6 {
		t.Errorf("Sum(1,2,3) %d %v", s, ok)
	}
	if _, ok := Sum(math.MaxInt64-1, 1, 1); ok {
		t.Error("an overflowing Sum answered")
	}
	if n, ok := Span(5, 9); !ok || n != 5 {
		t.Errorf("Span(5,9) %d %v", n, ok)
	}
	for _, c := range [][2]int64{{0, 3}, {4, 3}, {1, math.MaxInt64}} {
		if _, ok := Span(c[0], c[1]); ok {
			t.Errorf("Span%v answered", c)
		}
	}
	if o, ok := Over(10, 3); !ok || o != 7 {
		t.Errorf("Over(10,3) %d", o)
	}
	if o, ok := Over(3, 10); !ok || o != 0 {
		t.Errorf("Over(3,10) %d", o)
	}
	if _, ok := Over(-1, 0); ok {
		t.Error("Over of a negative answered")
	}
}
