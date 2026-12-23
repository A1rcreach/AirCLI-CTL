package x

import c "context"

type relay interface {
	Push(ctx c.Context, id string) error
}

func forward(nodeRelay relay, bs blobStore) {
	_ = nodeRelay.Push(c.TODO(), "id")
	_ = bs.Delete(c.TODO(), "k")
	ctx, cancel := c.WithTimeout(c.TODO(), 1)
	defer cancel()
	_ = bs.Delete(ctx, "k")
}
