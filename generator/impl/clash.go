package impl

import (
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/generator/core"
	"github.com/gfunc/subconvergo/generator/utils"
	pc "github.com/gfunc/subconvergo/proxy/core"
	C "github.com/metacubex/mihomo/config"
	R "github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
	"gopkg.in/yaml.v3"
)

// ClashGenerator implements the Generator interface for Clash
type ClashGenerator struct{}

func init() {
	core.RegisterGenerator(&ClashGenerator{})
}

// Name returns the generator name
func (g *ClashGenerator) Name() string {
	return "clash"
}

// Generate produces the Clash configuration
func (g *ClashGenerator) Generate(proxies []pc.ProxyInterface, groups []config.ProxyGroupConfig, rules []string, global *config.Settings, opts core.GeneratorOptions) (string, error) {
	baseConfig := opts.Base
	var base = make(map[string]any)
	if err := yaml.Unmarshal([]byte(baseConfig), &base); err != nil {
		log.Printf("[ClashGenerator] failed to parse base config err=%v", err)
		return "", fmt.Errorf("failed to parse base config: %w", err)
	}
	// Parse clash configuration
	var clash = &C.RawConfig{}
	if err := yaml.Unmarshal([]byte(baseConfig), clash); err != nil {
		log.Printf("[ClashGenerator] failed to parse base config err=%v", err)
		return "", fmt.Errorf("failed to parse base config: %w", err)
	}

	// Convert proxies to Clash format
	var clashProxies []map[string]interface{}
	var validProxies []pc.ProxyInterface
	for _, p := range proxies {
		if mixin, ok := p.(pc.ClashConvertableMixin); ok {
			config, err := mixin.ToClashConfig(&opts.ProxySetting)
			if err != nil {
				log.Printf("[ClashGenerator] failed to convert proxy %s: %v", p.GetRemark(), err)
				continue
			}
			clashProxies = append(clashProxies, config)
			validProxies = append(validProxies, p)
		} else {
			log.Printf("[ClashGenerator] unsupported proxy type=%T remark=%s", p, p.GetRemark())
			continue
		}
	}

	// Set proxies field name based on Clash config
	clash.Proxy = clashProxies
	base[utils.GetFieldTag("yaml", "Proxy", clash, "proxies")] = clashProxies

	// Generate proxy groups
	var proxyGroups []map[string]interface{}
	if len(groups) > 0 {
		for _, group := range groups {
			if group.OmitIfEmpty && strings.EqualFold(group.Type, "relay") {
				return "", fmt.Errorf("omit_if_empty is not supported for relay group %q", group.Name)
			}
		}
		proxyGroups = generateClashProxyGroups(validProxies, groups)
	}

	// Process relay groups migration to dialer-proxy using proxy-providers
	providers := make(map[string]interface{})

	// Build maps for quick lookup
	proxyConfigMap := make(map[string]map[string]interface{})
	for _, cfg := range clashProxies {
		if name, ok := cfg["name"].(string); ok {
			proxyConfigMap[name] = cfg
		}
	}

	groupConfigMap := make(map[string]config.ProxyGroupConfig)
	for _, g := range groups {
		groupConfigMap[g.Name] = g
	}

	// Helper to resolve a hop name to its proxies and type
	resolveHop := func(name string) ([]map[string]interface{}, string) {
		// Check if it's a group
		if g, ok := groupConfigMap[name]; ok {
			pNames := utils.FilterProxiesByRules(validProxies, g.Rule)
			var configs []map[string]interface{}
			for _, pn := range pNames {
				if c, ok := proxyConfigMap[pn]; ok {
					configs = append(configs, c)
				}
			}
			return configs, g.Type
		}
		// Check if it's a proxy
		if c, ok := proxyConfigMap[name]; ok {
			return []map[string]interface{}{c}, "select"
		}
		return nil, ""
	}

	for _, group := range groups {
		if strings.ToLower(group.Type) == "relay" {
			// Identify hops from rules
			// We use FilterProxiesByRules to expand regexes and []Group references
			hops := utils.FilterProxiesByRules(validProxies, group.Rule)
			if len(hops) < 2 {
				// Not enough hops, convert to select
				for idx, g := range proxyGroups {
					if g["name"] == group.Name {
						proxyGroups[idx]["type"] = "select"
						break
					}
				}
				continue
			}

			previousDialer := hops[0]

			// Iterate through subsequent hops
			for j := 1; j < len(hops); j++ {
				currentHopName := hops[j]
				hopConfigs, hopType := resolveHop(currentHopName)

				if len(hopConfigs) == 0 {
					log.Printf("[ClashGenerator] Relay hop %s not found", currentHopName)
					continue
				}

				// Create Provider
				providerName := fmt.Sprintf("%s-%s-provider", group.Name, currentHopName)

				// Rename proxies in payload to avoid conflicts and clarify context
				var payload []map[string]interface{}
				for _, cfg := range hopConfigs {
					newCfg := make(map[string]interface{})
					for k, v := range cfg {
						newCfg[k] = v
					}
					originalName := newCfg["name"].(string)
					newCfg["name"] = fmt.Sprintf("%s (via %s)", originalName, group.Name)
					payload = append(payload, newCfg)
				}

				providers[providerName] = map[string]interface{}{
					"type":    "inline",
					"payload": payload,
					"override": map[string]interface{}{
						"dialer-proxy": previousDialer,
					},
				}

				// Create Intermediate Group (or update final group)
				// If this is the last hop, we update the original relay group
				if j == len(hops)-1 {
					for idx, g := range proxyGroups {
						if g["name"] == group.Name {
							proxyGroups[idx]["type"] = "select" // Or inherit hopType? Usually select is safe for the entry point.
							// If the last hop was a url-test group, maybe we want url-test?
							// But the relay group itself is the entry.
							// Let's stick to select for the relay group itself, but it uses the provider.
							// Wait, if we use provider in a group, the group type matters.
							// If we want to load-balance or url-test the chained proxies, we should set type accordingly.
							if hopType != "" && hopType != "relay" {
								proxyGroups[idx]["type"] = hopType
							} else {
								proxyGroups[idx]["type"] = "select"
							}

							// Clear proxies and set use
							delete(proxyGroups[idx], "proxies")
							proxyGroups[idx]["use"] = []string{providerName}

							// Copy other properties from the hop group if it was a group?
							// E.g. url, interval.
							if gConf, ok := groupConfigMap[currentHopName]; ok {
								if gConf.URL != "" {
									proxyGroups[idx]["url"] = gConf.URL
								}
								if gConf.Interval > 0 {
									proxyGroups[idx]["interval"] = gConf.Interval
								}
							}
							break
						}
					}
				} else {
					// Intermediate hop
					intermediateGroupName := fmt.Sprintf("%s-%s", group.Name, currentHopName)
					intermediateGroup := map[string]interface{}{
						"name": intermediateGroupName,
						"type": "select", // Default to select for intermediate?
						"use":  []string{providerName},
					}
					if hopType != "" && hopType != "relay" {
						intermediateGroup["type"] = hopType
					}
					// Copy properties
					if gConf, ok := groupConfigMap[currentHopName]; ok {
						if gConf.URL != "" {
							intermediateGroup["url"] = gConf.URL
						}
						if gConf.Interval > 0 {
							intermediateGroup["interval"] = gConf.Interval
						}
					}

					proxyGroups = append(proxyGroups, intermediateGroup)
					previousDialer = intermediateGroupName
				}
			}
		}
	}

	proxyGroups = pruneEmptyClashGroups(validProxies, groups, proxyGroups)

	if len(proxyGroups) > 0 {
		clash.ProxyGroup = proxyGroups
		base[utils.GetFieldTag("yaml", "ProxyGroup", clash, "proxy-groups")] = proxyGroups
	}

	if len(providers) > 0 {
		if existing, ok := base["proxy-providers"].(map[string]interface{}); ok {
			for k, v := range providers {
				existing[k] = v
			}
		} else {
			base["proxy-providers"] = providers
		}
	}

	// Generate rules if enabled
	if opts.Rule {
		allRules := make([]string, 0)
		if len(rules) > 0 {
			allRules = append(allRules, rules...)
		}
		if len(opts.Rulesets) > 0 {
			allRules = append(allRules, generateClashRules(opts.Rulesets)...)
		}

		// Append original rules if overwrite is disabled
		if !opts.OverwriteOriginalRules {
			var originalRules []string
			// Try to find existing rules in base map
			// Keys could be "rules" or "Rule"
			keys := []string{"rules", "Rule"}
			for _, key := range keys {
				if val, ok := base[key]; ok {
					if rulesList, ok := val.([]interface{}); ok {
						for _, r := range rulesList {
							if s, ok := r.(string); ok {
								originalRules = append(originalRules, s)
							}
						}
					} else if rulesList, ok := val.([]string); ok {
						originalRules = append(originalRules, rulesList...)
					}
					break // Found rules
				}
			}
			if len(originalRules) > 0 {
				allRules = append(allRules, originalRules...)
			}
		}

		clash.Rule = allRules
		base[utils.GetFieldTag("yaml", "Rule", clash, "rules")] = allRules
	}

	// Marshal back to YAML
	output, err := yaml.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("failed to marshal output: %w", err)
	}

	return string(output), nil
}

func generateClashProxyGroups(proxies []pc.ProxyInterface, groups []config.ProxyGroupConfig) []map[string]interface{} {
	var result []map[string]interface{}

	for _, group := range groups {
		clashGroup := map[string]interface{}{
			"name": group.Name,
			"type": group.Type,
		}

		// Filter proxies based on group rules using advanced filtering
		filteredProxies := utils.FilterProxiesByRules(proxies, group.Rule)
		if len(filteredProxies) == 0 {
			// Add DIRECT or REJECT if no proxies matched
			filteredProxies = []string{"DIRECT"}
		}
		clashGroup["proxies"] = filteredProxies

		// Add type-specific fields
		groupType := strings.ToLower(group.Type)
		switch groupType {
		case "select", "url-test", "fallback", "load-balance":
			if group.URL != "" {
				clashGroup["url"] = group.URL
			}
			if group.Interval > 0 {
				clashGroup["interval"] = group.Interval
			}
			if group.Tolerance > 0 {
				clashGroup["tolerance"] = group.Tolerance
			}
			if group.Timeout > 0 {
				clashGroup["timeout"] = group.Timeout
			}
			// Add strategy for load-balance
			if groupType == "load-balance" && group.Strategy != "" {
				clashGroup["strategy"] = group.Strategy
			}
		}

		// Add lazy option if specified
		if group.Lazy != nil {
			clashGroup["lazy"] = *group.Lazy
		}

		// Add disable-udp option if specified
		if group.DisableUDP != nil {
			clashGroup["disable-udp"] = *group.DisableUDP
		}

		result = append(result, clashGroup)
	}

	return result
}

func pruneEmptyClashGroups(proxies []pc.ProxyInterface, groups []config.ProxyGroupConfig, generated []map[string]interface{}) []map[string]interface{} {
	omitted := make(map[string]bool)
	for {
		changed := false
		for _, group := range groups {
			if !group.OmitIfEmpty || omitted[group.Name] {
				continue
			}
			hasMember := false
			for _, member := range utils.FilterProxiesByRules(proxies, group.Rule) {
				if !omitted[member] {
					hasMember = true
					break
				}
			}
			if !hasMember {
				omitted[group.Name] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	if len(omitted) == 0 {
		return generated
	}

	optIn := make(map[string]bool)
	for _, group := range groups {
		optIn[group.Name] = group.OmitIfEmpty
	}
	result := make([]map[string]interface{}, 0, len(generated))
	for _, group := range generated {
		name, _ := group["name"].(string)
		if omitted[name] {
			continue
		}
		for _, field := range []string{"proxies", "use"} {
			members, ok := group[field].([]string)
			if !ok {
				continue
			}
			filtered := make([]string, 0, len(members))
			for _, member := range members {
				if !omitted[member] {
					filtered = append(filtered, member)
				}
			}
			group[field] = filtered
		}
		if !optIn[name] {
			if members, ok := group["proxies"].([]string); ok && len(members) == 0 {
				group["proxies"] = []string{"DIRECT"}
			}
		}
		result = append(result, group)
	}
	return result
}

// generateClashRules generates Clash rules from ruleset configs
func generateClashRules(rulesets []config.RulesetConfig) []string {
	var rules []string
	hasFinalRule := false

	for _, ruleset := range rulesets {
		// Handle inline rules passed via "ruleset" field (common in TOML/YAML/JSON)
		if ruleset.Rule == "" && strings.HasPrefix(ruleset.Ruleset, "[]") {
			ruleset.Rule = ruleset.Ruleset
			ruleset.Ruleset = ""
		}

		// Check if it's a direct rule (not a ruleset)
		if ruleset.Rule != "" {
			// Process special rule formats
			rule := ruleset.Rule

			// Handle []FINAL -> MATCH
			if strings.HasPrefix(rule, "[]FINAL") {
				rule = "MATCH," + ruleset.Group
				hasFinalRule = true
			} else if strings.HasPrefix(rule, "[]") {
				// Handle []GEOIP,CN -> GEOIP,CN or other [] prefixed rules
				// Remove the [] prefix and append group
				rule = strings.TrimPrefix(rule, "[]")
				if ruleset.Group != "" && !strings.Contains(rule, ","+ruleset.Group) {
					rule = rule + "," + ruleset.Group
				}
			}

			// Validate with mihomo clash
			if validateClashRule(rule) {
				rules = append(rules, rule)
			}
			continue
		}

		// Fetch and convert ruleset
		if ruleset.Ruleset != "" {
			content, err := utils.FetchRuleset(ruleset.Ruleset)
			if err != nil {
				log.Printf("[ClashGenerator] ruleset fetch failed %s err=%v", ruleset.Ruleset, err)
				// If fetch fails, add as RULE-SET reference
				rule := fmt.Sprintf("RULE-SET,%s,%s", ruleset.Ruleset, ruleset.Group)
				rules = append(rules, rule)
				continue
			}

			// Convert ruleset content to rules
			rulesetRules := convertRulesetToClash(content, ruleset.Type)
			for _, r := range rulesetRules {
				// Append group if not already present
				if !strings.Contains(r, ","+ruleset.Group) && ruleset.Group != "" {
					// Count commas to determine where to add group

					parts := strings.Split(r, ",")
					if len(parts) == 2 {
						// Add group as last parameter
						r = r + "," + ruleset.Group
					} else if len(parts) > 2 {
						// Insert group before last parameter
						r = strings.Join(parts[:len(parts)-1], ",") + "," + ruleset.Group + "," + parts[len(parts)-1]
					}
				}
				if validateClashRule(r) {
					rules = append(rules, r)
				}
			}
		}
	}

	// Only add final MATCH rule if there's no explicit FINAL rule
	if !hasFinalRule {
		rules = append(rules, "MATCH,DIRECT")
	}
	return rules
}

func validateClashRule(rule string) bool {
	tp, payload, target, params := RC.ParseRulePayload(rule, true)
	if strings.Contains(tp, "GEO") {
		return true
	}
	if target != "" {
		_, err := R.ParseRule(tp, payload, target, params, nil)
		return err == nil
	}
	return false
}

// convertRulesetToClash converts ruleset content to Clash format
// Handles Clash payload format, QuanX format, and Surge format
func convertRulesetToClash(content string, ruleType string) []string {
	var rules []string
	lines := strings.Split(content, "\n")

	// Check if it's Clash payload format
	isPayload := false
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "payload:") {
			isPayload = true
			break
		}
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}

		if strings.HasPrefix(line, "payload:") {
			continue
		}

		// Handle Clash payload format
		if isPayload {
			// Remove leading dash and quotes
			line = strings.TrimPrefix(line, "-")
			line = strings.TrimSpace(line)
			line = strings.Trim(line, "'\"")

			// Check if line already has rule type or if it's clash-classic
			if strings.Contains(line, ",") || ruleType == "clash-classic" {
				rules = append(rules, line)
				continue
			}

			// Detect rule type from content
			if strings.Contains(line, "/") {
				// IP-CIDR
				if strings.Count(line, ":") > 1 {
					rules = append(rules, "IP-CIDR6,"+line)
				} else {
					rules = append(rules, "IP-CIDR,"+line)
				}
			} else if strings.HasPrefix(line, ".") || strings.HasPrefix(line, "+.") {
				// Domain suffix
				line = strings.TrimPrefix(line, "+.")
				line = strings.TrimPrefix(line, ".")
				if strings.HasSuffix(line, ".*") {
					// Domain keyword
					line = strings.TrimSuffix(line, ".*")
					rules = append(rules, "DOMAIN-KEYWORD,"+line)
				} else {
					rules = append(rules, "DOMAIN-SUFFIX,"+line)
				}
			} else {
				// Full domain
				rules = append(rules, "DOMAIN,"+line)
			}
		} else {
			// Surge/QuanX format
			if ruleType == "surge" {
				rules = append(rules, line)
				continue
			}

			// Convert QuanX HOST to DOMAIN
			line = regexp.MustCompile(`^(?i:host)`).ReplaceAllString(line, "DOMAIN")
			line = regexp.MustCompile(`^(?i:host-suffix)`).ReplaceAllString(line, "DOMAIN-SUFFIX")
			line = regexp.MustCompile(`^(?i:host-keyword)`).ReplaceAllString(line, "DOMAIN-KEYWORD")
			line = regexp.MustCompile(`^(?i:ip6-cidr)`).ReplaceAllString(line, "IP-CIDR6")
			// remove // comments at end of line
			if idx := strings.Index(line, "//"); idx != -1 {
				line = strings.TrimSpace(line[:idx])
			}
			rules = append(rules, line)
		}
	}

	return rules
}
