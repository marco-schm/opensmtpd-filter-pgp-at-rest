package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	path := flag.String("config", "/etc/opensmtpd-filter-pgp-at-rest.json", "configuration file")
	flag.Parse()
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(path string) error {
	c, engine, err := prepare(path)
	if err != nil {
		return err
	}
	if err := newFilter(c, engine, os.Stdout).run(os.Stdin); err != nil {
		return fmt.Errorf("filter stopped: %w", err)
	}
	return nil
}

// prepare loads the configuration and validates and pins every recipient key.
func prepare(path string) (Config, cryptoEngine, error) {
	c, err := loadConfig(path)
	if err != nil {
		return c, cryptoEngine{}, fmt.Errorf("configuration error: %w", err)
	}
	engine := cryptoEngine{binary: c.GPG}
	for address, key := range c.keys {
		info, err := os.Lstat(key.KeyFile)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 1<<20 {
			return c, cryptoEngine{}, fmt.Errorf("unsafe key file for %s", address)
		}
		data, err := os.ReadFile(key.KeyFile)
		if err != nil || len(data) == 0 || len(data) > 1<<20 {
			return c, cryptoEngine{}, fmt.Errorf("cannot load key for %s", address)
		}
		key.key = data
		if err := engine.validateKey(key); err != nil {
			return c, cryptoEngine{}, fmt.Errorf("key validation failed for %s: %w", address, err)
		}
		c.keys[address] = key
	}
	return c, engine, nil
}
