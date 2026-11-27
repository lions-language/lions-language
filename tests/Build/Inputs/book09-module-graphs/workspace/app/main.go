package app

import (
  "example.com/book09/lib"
  "example.com/book09/third"
)

func Value() int { return lib.Value() + third.Value() }
