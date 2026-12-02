package api

import "example.com/tracepathdep/internal/core"

// Runner is implemented by Impl; the product dispatches through it.
type Runner interface {
	Safe()
}

// Impl reaches an internal symbol only through interface dispatch.
type Impl struct{}

// New produces the concrete implementation the product receives.
func New() Runner { return Impl{} }

// Safe is reachable from product code only through Runner.Safe.
func (Impl) Safe() { core.InterfaceOnly() }

// Run reaches the direct vulnerable target.
func Run() { core.Vulnerable() }

// init is a dependency package initializer: the release imports this package,
// so the init call is a release entrypoint edge.
func init() { core.InitOnly() }

// Ambiguous is implemented by two concrete types, so dispatch stays
// ambiguous even though NewAmbiguous produces only one of them.
type Ambiguous interface {
	Unsafe()
}

type AmbiguousA struct{}
type AmbiguousB struct{}

func (AmbiguousA) Unsafe() { core.AmbiguousOnly() }
func (AmbiguousB) Unsafe() {}

func NewAmbiguous(flag bool) Ambiguous {
	if flag {
		return AmbiguousA{}
	}
	return AmbiguousB{}
}

// Go starts a uniquely resolved function value in a goroutine.
func Go() {
	f := core.GoroutineOnly
	go f()
}

// Defer schedules a direct call.
func Defer() {
	defer core.DeferredOnly()
}

// hook is written by ConfigureHook as well as its initializer; the goroutine
// dispatch must stay PARTIAL because the reaching writes are not closed.
var hook = core.HookOnly

// ConfigureHook is not called by the product: the write still makes the
// package variable's candidate set unresolved.
func ConfigureHook() { hook = core.GoroutineOnly }

// GoHook invokes the package-level function variable.
func GoHook() { go hook() }

// UnusedClosure contains a goroutine statement inside a function literal
// that nothing invokes.
func UnusedClosure() {
	_ = func() { go core.ClosureOnly() }
}

// anonImpl is dispatched only through an anonymous interface.
type anonImpl struct{}

func (anonImpl) Anon() { core.AnonymousOnly() }

// DispatchAnon bounds a concrete value to an anonymous interface and calls it.
func DispatchAnon() {
	var x interface{ Anon() } = anonImpl{}
	x.Anon()
}

type unnamedB struct{}

func (unnamedB) UM() { core.UnnamedMOnly() }

type unnamedC struct{}

func (unnamedC) UN() { core.UnnamedNOnly() }

// unnamedA declares both interface methods but is never the receiver.
type unnamedA struct{}

func (unnamedA) UM() {}
func (unnamedA) UN() {}

// DispatchUnnamed dispatches through an unnamed embedded struct. The actual
// promoted method is unnamedB.UM, not unnamedA.UM.
func DispatchUnnamed() {
	var x interface {
		UM()
		UN()
	} = struct {
		unnamedB
		unnamedC
	}{}
	x.UM()
}
