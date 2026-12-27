//go:build !linux && !darwin

package main

import "errors"

func socketUID(_ uintptr) (uint32, error) {
	return 0, errors.New("peer credential authentication requires Linux or macOS")
}

func checkControlDirectory(_ string) error {
	return errors.New("peer credential authentication requires Linux or macOS")
}

func validSocketLength(string) bool { return false }
