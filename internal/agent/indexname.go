package agent

import (
	"fmt"
	"strings"
)

// A file's path travels as the name of its index on the server, which has to be
// a single path component. Path format 2 makes that reversible: % becomes %25
// and _ becomes %5F, and only then does / become __, so every "_" left in the
// name is a separator and nothing a file is called can be mistaken for one.
// Format 0 (no path_format in the manifest) is the original scheme that turned
// every "__" back into "/".

func encodeIndexName(rel string) string {
	r := strings.NewReplacer("%", "%25", "_", "%5F", "/", "__")
	return r.Replace(rel) + ".didx"
}

// decodeIndexName turns a format 2 index name back into the file's relative
// path. A name no agent would have written is an error, not a guess.
func decodeIndexName(name string) (string, error) {
	base := strings.TrimSuffix(name, ".didx")
	var b strings.Builder
	for i := 0; i < len(base); {
		switch base[i] {
		case '%':
			if strings.HasPrefix(base[i:], "%25") {
				b.WriteByte('%')
			} else if strings.HasPrefix(base[i:], "%5F") {
				b.WriteByte('_')
			} else {
				return "", fmt.Errorf("bad escape in index name %q", name)
			}
			i += 3
		case '_':
			if i+1 >= len(base) || base[i+1] != '_' {
				return "", fmt.Errorf("stray underscore in index name %q", name)
			}
			b.WriteByte('/')
			i += 2
		default:
			b.WriteByte(base[i])
			i++
		}
	}
	return b.String(), nil
}

// legacyIndexName decodes a backup made before path_format existed.
func legacyIndexName(name string) string {
	return strings.ReplaceAll(strings.TrimSuffix(name, ".didx"), "__", "/")
}
