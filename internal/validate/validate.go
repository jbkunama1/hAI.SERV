// Package validate prüft Eingaben streng, bevor der Agent sie verwendet.
package validate

import (
	"errors"
	"regexp"
	"strings"
)

var (
	labelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	actionRe = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*)*$`)
)

// ErrInvalidDomain wird bei ungültigen Domainnamen zurückgegeben.
var ErrInvalidDomain = errors.New("ungültiger Domainname")

// Domain prüft einen Domainnamen (nur ASCII/Punycode, kleingeschrieben, mindestens zwei Labels).
func Domain(name string) error {
	if len(name) == 0 || len(name) > 253 || name != strings.ToLower(name) {
		return ErrInvalidDomain
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return ErrInvalidDomain
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return ErrInvalidDomain
		}
	}
	if tld := labels[len(labels)-1]; tld[0] >= '0' && tld[0] <= '9' {
		return ErrInvalidDomain
	}
	return nil
}

// Action prüft den Namen einer Agent-Aktion, z. B. "domain.create".
func Action(name string) bool {
	return len(name) <= 64 && actionRe.MatchString(name)
}
