module example.com/book09/app

go 1.24.0

require (
  example.com/book09/lib v0.0.0
  example.com/book09/third v1.0.0
)

replace example.com/book09/lib v0.0.0 => ../lib
