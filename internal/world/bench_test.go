package world

import (
	"testing"
)

// The largest answer there is: a sealed export with 200 rows.
func BenchmarkArchive(b *testing.B) {
	w := newWorld(b, "https://shop.example.com")
	j := w.job(1, 100_000)
	b.ReportAllocs()
	for b.Loop() {
		w.archive(1, j)
	}
}

func BenchmarkNew(b *testing.B) {
	secret := newSecret()
	b.ReportAllocs()
	for b.Loop() {
		New(secret, "", "https://shop.example.com")
	}
}
