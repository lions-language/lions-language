import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) != 4 || os.Args[3] != "1" {
		os.Exit(2)
	}
	size, err := strconv.ParseUint(os.Args[2], 10, 64)
	if err != nil || size > 65536 {
		os.Exit(2)
	}
	var observed int
	switch os.Args[1] {
	case "map-string-mixed":
		observed = V2MapStringMixed(int(size))
	case "map-pair-mixed":
		observed = V2MapPairMixed(int(size))
	case "map-interface-mixed":
		observed = V2MapInterfaceMixed(int(size))
	case "map-pointer-local":
		observed = V2MapPointerLocal(int(size))
	default:
		os.Exit(2)
	}
	fmt.Printf("RESULT %s %d 1 %d\n", os.Args[1], size, observed)
}
