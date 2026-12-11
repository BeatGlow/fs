package pool

import (
	"context"
	"strconv"
	"testing"
)

// BenchmarkGetPut takes and returns connections from many goroutines. With
// a cap below the number of goroutines they also wait for each other.
func BenchmarkGetPut(b *testing.B) {
	for _, max := range []int{4, 1024} {
		b.Run("max="+strconv.Itoa(max), func(b *testing.B) {
			p := New(Config[*fakeConn]{
				Max:  max,
				Dial: func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil },
			})
			b.Cleanup(p.Close)
			ctx := b.Context()
			b.ReportAllocs()
			b.SetParallelism(4)
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					c, err := p.Get(ctx)
					if err != nil {
						b.Error(err)
						return
					}
					p.Put(c)
				}
			})
		})
	}
}
