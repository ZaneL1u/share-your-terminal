package config

import producterrors "github.com/ZaneL1u/share-your-terminal/internal/errors"

func invalid() error      { return producterrors.New(producterrors.InvalidConfig) }
func storageError() error { return producterrors.New(producterrors.ConfigIO) }
func conflict() error     { return producterrors.New(producterrors.ConfigConflict) }
func uncertain() error    { return producterrors.New(producterrors.ConfigDurabilityUnknown) }
