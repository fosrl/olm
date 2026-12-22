//go:build !(linux && !android) && !windows && !(darwin && !ios)

package blockpage

func publicCAPath() string { return "" }

func setNodeCAEnv(string) error { return nil }

func unsetNodeCAEnv(string) error { return nil }
