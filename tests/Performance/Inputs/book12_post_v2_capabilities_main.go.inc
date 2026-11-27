import (
	"fmt"
	"os"
	"strconv"
	"time"
)

func postV2Kernel(name string, size int) (int, bool) {
	switch name {
	case "map-hint":
		return V2MapHint(size), true
	case "pointer-slice-make":
		return V2PointerSliceMakeCheck(size), true
	case "interface-slice-make":
		return V2InterfaceSliceMakeCheck(size), true
	case "nested-map-container":
		return V2NestedMap(size), true
	case "nested-slice-container":
		return V2NestedSlice(size), true
	default:
		return 0, false
	}
}

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	size, sizeErr := strconv.Atoi(os.Args[2])
	iterations, iterationsErr := strconv.Atoi(os.Args[3])
	if sizeErr != nil || iterationsErr != nil || size < 0 || size > 65536 ||
		iterations <= 0 || iterations > 1000000 {
		os.Exit(2)
	}
	checksum := uint64(0)
	started := time.Now()
	for turn := 0; turn < iterations; turn++ {
		value, ok := postV2Kernel(os.Args[1], size)
		if !ok {
			os.Exit(2)
		}
		checksum = checksum*131 + uint64(value)
	}
	elapsed := time.Since(started).Nanoseconds()
	fmt.Printf("RESULT %s %d %d %d 0 %d %.9f\n", os.Args[1], size, iterations,
		checksum, elapsed, float64(elapsed)/float64(iterations))
}
