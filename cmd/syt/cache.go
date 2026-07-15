package main

import (
	"context"

	"github.com/ZaneL1u/share-your-terminal/internal/bootstrap"
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

func cacheClean(ctx context.Context, d config.Document) error {
	if bootstrap.Clean(ctx, d.TargetDownload.CacheRoot) != nil {
		return cli.ErrInternal
	}
	return nil
}
