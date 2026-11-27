package differential

type Inner struct{}

func (Inner) M() int { return 0 }

type Outer struct{ Inner }

var Selection = Outer{}.M
