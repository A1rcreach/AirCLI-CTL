package api

import "github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

// Key is the object's runtime-local key (runtimes: a unit's name,
// container/<name>, compose/<project>, <namespace>/<kind>/<name>; "" when
// the reference names no object).
func (r RuntimeRef) Key() string {
	switch {
	case r.Systemd != nil:
		return runtimes.UnitKey(r.Systemd.Unit)
	case r.Docker != nil:
		return r.Docker.Key()
	case r.Kube != nil:
		return r.Kube.Key()
	}
	return ""
}

// Object is the object's runtime-qualified name, what every client shows
// as a service's or a candidate's OBJECT (runtimes.Object:
// systemd:<unit>, docker:container/<name>, docker:compose/<project>,
// kube:<namespace>/<kind>/<name>).
func (r RuntimeRef) Object() string { return runtimes.Object(r.Kind, r.Key()) }

// Label names the object for a message ("unit nginx.service", "compose
// project app-stack", "container redis", "workload default/deployment/web").
func (r RuntimeRef) Label() string {
	switch {
	case r.Systemd != nil:
		return "unit " + r.Systemd.Unit
	case r.Docker != nil && r.Docker.Project != "":
		return "compose project " + r.Docker.Project
	case r.Docker != nil:
		return "container " + r.Docker.Name
	case r.Kube != nil:
		return "workload " + r.Kube.Namespace + "/" + r.Kube.Kind + "/" + r.Kube.Name
	}
	return r.Kind
}

// Key is the Docker object's key: compose/<project> for a compose
// project, else container/<name> (runtimes.DockerKey).
func (r DockerRef) Key() string { return runtimes.DockerKey(r.Name, r.Project) }

// Key is the Kubernetes workload's key: <namespace>/<kind>/<name>
// (runtimes.WorkloadKey).
func (r KubeRef) Key() string { return runtimes.WorkloadKey(r.Namespace, r.Kind, r.Name) }

// Label names the workload for a message.
func (r KubeRef) Label() string {
	return "workload " + r.Namespace + "/" + r.Kind + "/" + r.Name
}
