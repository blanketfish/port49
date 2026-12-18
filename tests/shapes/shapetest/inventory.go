package shapetest

import (
	"errors"
	"regexp"
	"strings"
)

var (
	fileLine     = regexp.MustCompile(`(?m)^inventory_file: .*\n`)
	serviceBlock = regexp.MustCompile(`(?m)^# inventory:\n(?:#  +[^\n]*\n)+`)
)

// UseInventoryService is the shipped port49d.yaml or port49-broker.yaml after the step of "First sync" that moves it to
// port49-inventory: inventory_file is gone, and the commented inventory: block is in force.
func UseInventoryService(body string) (string, error) {
	block := serviceBlock.FindString(body)
	if len(fileLine.FindAllString(body, -1)) != 1 || block == "" {
		return "", errors.New("shapetest: the config has no inventory_file line, or no commented inventory: block after it")
	}
	live := regexp.MustCompile(`(?m)^# `).ReplaceAllString(block, "")
	return fileLine.ReplaceAllString(strings.Replace(body, block, live, 1), ""), nil
}
