package differential

type ImpossibleInterface interface{ I() }
type ImpossibleType struct{}

func impossible(x ImpossibleInterface) { _ = x.(ImpossibleType) }
