package svc2

const ref = "secret://x"

type deleg interface{ AuthorizeDelegation() error }

func f(d deleg) error { return d.AuthorizeDelegation() }
