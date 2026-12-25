package core

import (
	"slices"
	"testing"

	"github.com/gfunc/subconvergo/config"
	pc "github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
)

type mockGenerator struct{}

func (m *mockGenerator) Name() string {
	return "mock"
}

func (m *mockGenerator) Generate(proxies []pc.ProxyInterface, groups []config.ProxyGroupConfig, rules []string, global *config.Settings, opts GeneratorOptions) (string, error) {
	return "mock output", nil
}

type namedGenerator struct {
	mockGenerator
	name string
}

func (g *namedGenerator) Name() string {
	return g.name
}

func TestGeneratorNames(t *testing.T) {
	RegisterGenerator(&namedGenerator{name: "zzz"})
	RegisterGenerator(&namedGenerator{name: "aaa"})

	names := GeneratorNames()
	assert.Contains(t, names, "zzz")
	assert.Contains(t, names, "aaa")
	assert.True(t, slices.IsSorted(names), "GeneratorNames() = %v, want sorted", names)
}

func TestRegisterAndGetGenerator(t *testing.T) {
	mock := &mockGenerator{}
	RegisterGenerator(mock)

	g, err := GetGenerator("mock")
	assert.NoError(t, err)
	assert.Equal(t, mock, g)

	_, err = GetGenerator("nonexistent")
	assert.Error(t, err)
}
