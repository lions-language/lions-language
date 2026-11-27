//go:build linux && amd64
// +build linux,amd64

package syntaxfixture

import (
	"context"
	alias "io"
	. "math"
)

const (
	answer = 0b10_1010
	hex    = 0x1.fp+2
	unit   = 3i
)

type Number interface {
	~int | ~int64 | ~float64
}

type Pair[K comparable, V any] struct {
	Key   K `json:"key"`
	Value V
	*context.Context
}

type Mapper[K comparable, V any] interface {
	Map(K) (V, error)
	Pair[K, V]
}

type Alias = map[string][]byte
type SendOnly chan<- int
type ReceiveOnly <-chan int
type Function func(...int) (int, error)

var (
	global Alias = map[string][]byte{"answer": {4, 2}}
	reader alias.Reader
	pi     = Pi
)

func Transform[T Number](input []T, fn func(T) T) []T {
	result := make([]T, 0, len(input))
	for index, value := range input {
		if mapped := fn(value); mapped > 0 {
			result = append(result, mapped)
		} else if mapped == 0 {
			continue
		} else {
			break
		}
		_ = index
	}
	return result
}

func (pair *Pair[K, V]) Method(ctx context.Context, channel <-chan V) (value V, ok bool) {
	defer func() { _ = recover() }()
	go func() { channel <- pair.Value }()
	select {
	case value, ok = <-channel:
		return value, ok
	case <-ctx.Done():
		var zero V
		return zero, false
	default:
		panic("unreachable")
	}
}

func Control(value any) int {
label:
	for i := 0; i < 10; i++ {
		switch typed := value.(type) {
		case nil:
			fallthrough
		case int, int64:
			_ = typed
		default:
			goto label
		}
	}
	return len(global[:])
}
