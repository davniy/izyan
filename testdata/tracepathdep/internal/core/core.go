package core

// Vulnerable is reached by a fully static product -> api.Run -> core chain.
func Vulnerable() {}

// InterfaceOnly is reached through the Runner interface hop, which has a
// unique concrete implementation in the loaded closure.
func InterfaceOnly() {}

// AmbiguousOnly is reached through an interface with two concrete
// implementations; the hop must stay PARTIAL with named alternatives.
func AmbiguousOnly() {}

// GoroutineOnly is reached through `go f()` where f is a uniquely resolved
// function value.
func GoroutineOnly() {}

// DeferredOnly is reached through a deferred direct call.
func DeferredOnly() {}

// InitOnly is reached only from api's package initializer.
func InitOnly() {}

// HookOnly is reached through a package-level function variable that another
// function also writes.
func HookOnly() {}

// ClosureOnly is referenced only inside a function literal that is never
// invoked.
func ClosureOnly() {}

// AnonymousOnly is reached through an anonymous interface dispatch.
func AnonymousOnly() {}

// UnnamedMOnly is reached through an unnamed embedded struct's promoted
// method.
func UnnamedMOnly() {}

// UnnamedNOnly is the sibling promoted method of the unnamed struct.
func UnnamedNOnly() {}

// Dead has no callers anywhere in the loaded closure.
func Dead() {}
