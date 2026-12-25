package core

import (
	"fmt"
	"slices"
	"sync"
)

var (
	generators = make(map[string]Generator)
	mu         sync.RWMutex
)

// RegisterGenerator registers a generator
func RegisterGenerator(g Generator) {
	mu.Lock()
	defer mu.Unlock()
	generators[g.Name()] = g
}

// GeneratorNames returns the registered generator names, sorted
func GeneratorNames() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(generators))
	for name := range generators {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// GetGenerator returns a generator by name
func GetGenerator(name string) (Generator, error) {
	mu.RLock()
	defer mu.RUnlock()
	if g, ok := generators[name]; ok {
		return g, nil
	}
	return nil, fmt.Errorf("generator not found: %s", name)
}
