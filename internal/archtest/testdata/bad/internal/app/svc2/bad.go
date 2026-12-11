package svc2

const ref = "secret://x"

type ev interface{ Evaluate() bool }

func f(e ev) bool { return e.Evaluate() }
