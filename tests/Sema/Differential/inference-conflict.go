package differential

func Same[T any](left, right T) {}

func inferenceConflict() { Same(1, "x") }
