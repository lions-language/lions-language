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
	if sizeErr != nil || iterationsErr != nil || iterations == 0 {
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
		case "map-int":
			observed = MapInt(int(size))
		case "map-miss":
			observed = MapMiss(int(size))
		case "map-churn":
			observed = MapChurn(int(size))
		case "map-pair":
			observed = MapPair(int(size))
		case "map-interface-int":
			observed = MapInterfaceInt(int(size))
		case "map-string-small":
			observed = MapStringSmall(int(size))
		case "slice-prealloc":
			observed = SlicePrealloc(int(size))
		case "slice-grow":
			observed = SliceGrow(int(size))
		case "slice-copy":
			observed = SliceCopy(int(size))
		case "slice-clear":
			observed = SliceClear(int(size))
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
