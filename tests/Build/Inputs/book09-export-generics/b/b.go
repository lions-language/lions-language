package b

import "book09/export/a"

func Value() int { return a.Identity[int](42) }
