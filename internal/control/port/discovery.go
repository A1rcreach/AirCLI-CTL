package port

// DiscoveryRepo keeps Docker discovery's own state: the objects an admin
// keeps it off, when it first saw each object and since when each
// service's object is missing (unix seconds; what the stability window
// and the removal grace count from). Owned by control/app/discovery.
type DiscoveryRepo interface {
	IgnoredObjects() ([]string, error)
	IgnoreObject(key, by string, at int64) error
	UnignoreObject(key string) error
	DiscoveryBookkeeping() (seen, missing map[string]int64, err error)
	PutDiscoveryBookkeeping(seen, missing map[string]int64) error
}
