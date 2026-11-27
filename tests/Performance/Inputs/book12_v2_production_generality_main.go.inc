import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	size, sizeErr := strconv.ParseUint(os.Args[2], 10, 64)
	iterations, iterationsErr := strconv.ParseUint(os.Args[3], 10, 64)
	if sizeErr != nil || iterationsErr != nil || iterations == 0 || size > 65536 {
		os.Exit(2)
	}
	var before runtime.MemStats
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var checksum uint64
	started := time.Now()
	for turn := uint64(0); turn < iterations; turn++ {
		var observed int
		switch os.Args[1] {
		case "map-update-existing":
			observed = V2MapUpdateExisting(int(size))
		case "map-delete":
			observed = V2MapDelete(int(size))
		case "map-clear":
			observed = V2MapClear(int(size))
		case "map-iter-dense":
			observed = V2MapIterDense(int(size))
		case "map-iter-sparse":
			observed = V2MapIterSparse(int(size))
		case "slice-append-in-place":
			observed = V2SliceAppendInPlace(int(size))
		case "slice-grow-once":
			observed = V2SliceGrowOnce(int(size))
		case "slice-append-variadic":
			observed = V2SliceAppendVariadic(int(size))
		case "slice-self-append":
			observed = V2SliceSelfAppend(int(size))
		case "slice-partial-clear":
			observed = V2SlicePartialClear(int(size))
		case "slice-len-cap":
			observed = V2SliceLenCap(int(size))
		default:
			os.Exit(2)
		}
		checksum = checksum*131 + uint64(observed)
	}
	elapsed := time.Since(started).Nanoseconds()
	runtime.ReadMemStats(&after)
	fmt.Printf("RESULT %s %d %d %d %d %d %.9f\n", os.Args[1], size, iterations,
		checksum, after.Mallocs-before.Mallocs, elapsed, float64(elapsed)/float64(iterations))
}
