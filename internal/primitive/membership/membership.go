// Package membership is the one rule of runtime object exclusivity both
// planes apply (the host agent's attribution, domain/discovery; the
// control plane's automatic registration, control/domain/discovery): a
// compose project and its containers belong to one service at most.
//
//	R6 claimed  a service names the object, or names the compose project
//	            the container is a member of (ViaProject)
//	R7 member   an unclaimed container of a compose project is not a unit
//	            of its own: the project is
//	R8 split    a member of an unclaimed project is claimed alone: the
//	            project is neither split nor registered whole; it and its
//	            unclaimed members stay with the reason
//
// Anything else is free: the unit discovery may register. A one-off run
// (compose run) is never a member. It is pure and knows no service, only
// names.
package membership

// Object kinds.
const (
	Project   = "project"
	Container = "container"
)

// Rule names the rule a verdict comes from.
type Rule string

// Rules.
const (
	Claimed Rule = "R6"
	Member  Rule = "R7"
	Split   Rule = "R8"
	Free    Rule = "free"
)

// Object is a compose project or a container (Project names a
// container's project, "" = none; Oneoff a one-off run).
type Object struct {
	Kind, Name, Project string
	Oneoff              bool
}

// Owners are the services naming objects: compose projects and
// containers by name.
type Owners struct {
	Projects, Containers map[string]string
}

// Verdict is one object's rule, the service that claims it (Claimed;
// ViaProject when it is claimed through its project) and why.
type Verdict struct {
	Rule       Rule
	Service    string
	ViaProject bool
	Reason     string
}

// member is the project a container counts as a member of ("" = none).
func (o Object) member() string {
	if o.Kind != Container || o.Oneoff {
		return ""
	}
	return o.Project
}

// Judge applies the rules to objs; verdicts are in objs' order.
func Judge(objs []Object, own Owners) []Verdict {
	split := map[string]string{} // project → a member claimed alone ("name is claimed by service s")
	for _, o := range objs {
		p := o.member()
		if s := own.Containers[o.Name]; p != "" && s != "" && own.Projects[p] == "" {
			if _, seen := split[p]; !seen {
				split[p] = o.Name + " is claimed by service " + s
			}
		}
	}
	out := make([]Verdict, len(objs))
	for i, o := range objs {
		p := o.member()
		switch {
		case o.Kind == Project && own.Projects[o.Name] != "":
			out[i] = Verdict{Rule: Claimed, Service: own.Projects[o.Name]}
		case o.Kind == Container && own.Containers[o.Name] != "":
			out[i] = Verdict{Rule: Claimed, Service: own.Containers[o.Name]}
		case p != "" && own.Projects[p] != "":
			out[i] = Verdict{Rule: Claimed, Service: own.Projects[p], ViaProject: true, Reason: "member of compose project " + p}
		case o.Kind == Project && split[o.Name] != "":
			out[i] = Verdict{Rule: Split, Reason: "member " + split[o.Name] + ": the project is neither split nor registered whole; adopt its other containers on their own if needed"}
		case p != "" && split[p] != "":
			out[i] = Verdict{Rule: Split, Reason: "compose project " + p + " is split (member " + split[p] + "): adopt this container on its own if needed"}
		case p != "":
			out[i] = Verdict{Rule: Member, Reason: "part of compose project " + p + ", which is the unit"}
		default:
			out[i] = Verdict{Rule: Free}
		}
	}
	return out
}
