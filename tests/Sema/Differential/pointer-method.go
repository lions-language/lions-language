package differential

type Pointer interface{ P() }
type Item struct{}

func (*Item) P() {}

var _ Pointer = Item{}
