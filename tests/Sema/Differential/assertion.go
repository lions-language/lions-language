package differential

type AssertionInterface interface{ A() }
type AssertionType struct{}

func (AssertionType) A() {}

func assertion(x AssertionInterface) { _, _ = x.(AssertionType) }
