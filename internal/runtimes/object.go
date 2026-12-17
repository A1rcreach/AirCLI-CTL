package runtimes

import "strings"

// Runtime objects: the one spelling of a runtime object every plane, the
// wire and the clients share. A key is runtime-local (what discovery's
// ignore list and claims hold for Docker objects); an object name
// qualifies the key with its runtime (<kind>:<key>: the OBJECT a client
// shows). Nothing else spells an object by hand.
//
//	systemd unit         systemd:<unit>             key <unit>
//	Docker container     docker:container/<name>    key container/<name>
//	compose project      docker:compose/<project>   key compose/<project>
//	Kubernetes workload  kube:<ns>/<kind>/<name>    key <ns>/<kind>/<name>
const (
	// DockerContainer and DockerCompose are the two kinds of Docker
	// object a key names.
	DockerContainer = "container"
	DockerCompose   = "compose"
)

// UnitKey is a systemd unit's key: its name.
func UnitKey(unit string) string { return unit }

// ContainerKey is a Docker container's key (container/<name>).
func ContainerKey(name string) string { return DockerContainer + "/" + name }

// ComposeKey is a compose project's key (compose/<project>).
func ComposeKey(project string) string { return DockerCompose + "/" + project }

// DockerKey is a Docker object's key: the project's when project is set
// (a compose project), else the container's.
func DockerKey(container, project string) string {
	if project != "" {
		return ComposeKey(project)
	}
	return ContainerKey(container)
}

// WorkloadKey is a Kubernetes workload's key (<namespace>/<kind>/<name>).
func WorkloadKey(namespace, kind, name string) string {
	return namespace + "/" + kind + "/" + name
}

// Object is the runtime-qualified name of the object key names on kind
// (<kind>:<key>; the kind alone when key is empty).
func Object(kind, key string) string {
	if key == "" {
		return kind
	}
	return kind + ":" + key
}

// ParseDockerKey splits a Docker object key into its kind (DockerCompose
// or DockerContainer) and name; ok is false for anything else. The name
// is not validated (validate.ComposeProject, validate.ContainerName).
func ParseDockerKey(key string) (kind, name string, ok bool) {
	k, n, cut := strings.Cut(key, "/")
	if !cut || n == "" || (k != DockerCompose && k != DockerContainer) {
		return "", "", false
	}
	return k, n, true
}
