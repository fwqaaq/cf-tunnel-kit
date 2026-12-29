package webassets

import (
	"io/fs"
	"testing"
)

func TestEmbeddedWebAssets(t *testing.T) {
	for _, name := range []string{"index.html", "app.js", "styles.css"} {
		data, err := fs.ReadFile(FS, name)
		if err != nil {
			t.Fatalf("embedded asset %q missing: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("embedded asset %q is empty", name)
		}
	}
}
