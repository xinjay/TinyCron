//go:build !linux

package main

func checkDataDirOwnership(_ string) error {
	return nil
}
