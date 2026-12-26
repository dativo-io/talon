package pricecheck

import (
	"os"
	"sort"
)

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }

func sorted(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
