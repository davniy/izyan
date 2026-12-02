package main

import "example.com/tracepathdep/api"

func main() {
	api.Run()
	dispatch()
	dispatchAmbiguous()
	api.Go()
	api.Defer()
	api.GoHook()
	api.UnusedClosure()
	api.DispatchAnon()
	api.DispatchUnnamed()
}

func dispatch() {
	var r api.Runner = api.New()
	r.Safe()
}

func dispatchAmbiguous() {
	var a api.Ambiguous = api.NewAmbiguous(true)
	a.Unsafe()
}
