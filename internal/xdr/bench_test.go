package xdr

import (
	"fmt"
	"testing"
)

func BenchmarkEncodeScalars(b *testing.B) {
	e := NewEncoder(make([]byte, 0, 256))
	b.ReportAllocs()
	for b.Loop() {
		e.Reset()
		for i := range 16 {
			e.Uint32(uint32(i))
			e.Uint64(uint64(i))
		}
		if err := e.String("hello.txt", 255); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeScalars(b *testing.B) {
	e := NewEncoder(nil)
	for i := range 16 {
		e.Uint32(uint32(i))
		e.Uint64(uint64(i))
	}
	if err := e.String("hello.txt", 255); err != nil {
		b.Fatal(err)
	}
	buf := e.Bytes()
	b.ReportAllocs()
	for b.Loop() {
		d := NewDecoder(buf, Limits{})
		for range 16 {
			if _, err := d.Uint32(); err != nil {
				b.Fatal(err)
			}
			if _, err := d.Uint64(); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := d.String(255); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpaque(b *testing.B) {
	for _, size := range []int{64, 4 << 10, 1 << 20} {
		data := make([]byte, size)
		e := NewEncoder(make([]byte, 0, size+8))
		b.Run(fmt.Sprintf("encode/%d", size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				e.Reset()
				if err := e.Opaque(data, 0); err != nil {
					b.Fatal(err)
				}
			}
		})
		enc := NewEncoder(nil)
		if err := enc.Opaque(data, 0); err != nil {
			b.Fatal(err)
		}
		buf := enc.Bytes()
		b.Run(fmt.Sprintf("decode/%d", size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				d := NewDecoder(buf, Limits{})
				if _, err := d.Opaque(0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFixedOpaque(b *testing.B) {
	e := NewEncoder(make([]byte, 0, 64))
	data := make([]byte, 13) // forces padding
	b.ReportAllocs()
	for b.Loop() {
		e.Reset()
		e.FixedOpaque(data)
	}
}
