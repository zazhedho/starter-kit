package architecture

import (
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"testing"
)

func TestRouterRootDoesNotImportRepositories(t *testing.T) {
	repoFiles(t, func(file string, src []byte) {
		if path.Dir(file) != "internal/router" {
			return
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if underTree(name, modulePath+"/internal/repositories") {
				t.Errorf("%s imports repository %q; build it in the feature's wiring", file, name)
			}
		}
	})
}
