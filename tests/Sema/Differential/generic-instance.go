package differential

func Identity[T ~int](x T) *T { return &x }

var GenericResult = Identity(1)
