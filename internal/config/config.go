// Package config composes honeypot Options from three optional layers.
//
// The precedence order is fixed and deliberate. Defaults apply first, then the
// JSON file, then the environment. Environment wins because it is the layer a
// container platform can change without rebuilding an image, and the file wins
// over defaults because it is the layer a deployer commits on purpose.
//
// Every dependency is injected. Compose takes a getenv function and a readFile
// function, so this package never touches the process environment or the
// filesystem on its own and tests drive it with fakes.
package config

import (
	"fmt"

	"major666/internal/config/env"
	"major666/internal/config/file"
	"major666/internal/core/options"
)

// Loader reads the bytes of a file. os.ReadFile satisfies it.
type Loader func(path string) ([]byte, error)

// Compose builds a validated Options value from the three layers.
//
// filePath may be empty, in which case the file layer is skipped. getenv may be
// nil, in which case the environment layer is skipped. readFile may be nil when
// filePath is empty and AdCopyFile is unset.
func Compose(getenv func(string) string, filePath string, readFile Loader) (options.Options, error) {
	opts := options.DefaultOptions()

	if filePath != "" {
		if readFile == nil {
			return opts, fmt.Errorf("config: a file loader is required to read %s", filePath)
		}
		data, err := readFile(filePath)
		if err != nil {
			return opts, fmt.Errorf("config: read %s: %w", filePath, err)
		}
		if err := file.Apply(&opts, data); err != nil {
			return opts, fmt.Errorf("config: %s: %w", filePath, err)
		}
	}

	if err := env.Apply(&opts, getenv); err != nil {
		return opts, err
	}

	if opts.AdCopyFile != "" {
		if readFile == nil {
			return opts, fmt.Errorf("config: a file loader is required to read ad copy from %s", opts.AdCopyFile)
		}
		data, err := readFile(opts.AdCopyFile)
		if err != nil {
			return opts, fmt.Errorf("config: read ad copy %s: %w", opts.AdCopyFile, err)
		}
		if len(data) > 0 {
			opts.AdCopy = string(data)
		}
	}

	if err := opts.Validate(); err != nil {
		return opts, err
	}
	return opts, nil
}
