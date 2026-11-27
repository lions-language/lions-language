package differential

func iterator(yield func(int, string) bool) {}

func rangeFunction() {
	for key, value := range iterator {
		_, _ = key, value
	}
}
