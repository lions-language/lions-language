module example.com/book09/main

go 1.16

require (
	example.com/book09/a v1.0.0
	example.com/book09/b v1.0.0
	example.com/book09/fetched v1.2.0
	example.com/book09/modern v1.0.0
	example.com/book09/replaced v1.0.0
)

replace example.com/book09/a v1.0.0 => ../a
replace example.com/book09/b v1.0.0 => ../b
replace example.com/book09/fetched v1.2.0 => ../fetched
replace example.com/book09/modern v1.0.0 => ../modern
replace example.com/book09/replaced v1.0.0 => ../source
replace example.com/book09/shared => ../shared
replace example.com/book09/hidden => ../hidden
