package policy

import "os"

func writeSpec(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
