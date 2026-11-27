module example.com/book09/single

go 1.24.0

toolchain go1.24.6

require example.com/book09/dep v1.2.0

replace example.com/book09/dep v1.2.0 => ./dep

exclude example.com/book09/unused v1.0.0

retract v0.9.0
