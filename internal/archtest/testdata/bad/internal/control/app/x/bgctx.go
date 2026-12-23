package x

import "context"

type blobStore interface {
	Delete(ctx context.Context, key string) error
}

func cleanup(bs blobStore) {
	_ = bs.Delete(context.Background(), "k")
}
