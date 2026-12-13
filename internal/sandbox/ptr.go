package sandbox

import "unsafe"

// uintptrOf passes a struct to a system call.
func uintptrOf[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }
