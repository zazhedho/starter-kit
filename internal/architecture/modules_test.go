package architecture

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestModulesListDetectsViolations(t *testing.T) {
	for _, c := range []struct {
		name string
		decl string
		want string
	}{
		{"function", `func modules(d module.Deps) []module.Entry { return nil }`, "var modules = []module.Entry"},
		{"computed list", `var modules = buildModules()`, "var modules = []module.Entry"},
		{"wrong slice type", `var modules = []other.Entry{}`, "var modules = []module.Entry"},
		{"bound registrar", `var modules = []module.Entry{{Name: "a", Register: routera.Bind(x)}}`, "router<m>.Register"},
		{"missing registrar", `var modules = []module.Entry{{Name: "a"}}`, "router<m>.Register"},
		{"different module registrar", `var modules = []module.Entry{{Name: "a", Register: routerb.Register}}`, "router<m>.Register"},
		{"static list", `var modules = []module.Entry{{Name: "a", Register: routera.Register}}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			assertModuleProblems(t, modulesListProblems([]byte("package router\n"+c.decl)), c.want)
		})
	}
}

func TestRouterModuleDetectsViolations(t *testing.T) {
	const register = "func Register(routes gin.IRouter, deps module.Deps) (err error) { return nil }"
	for _, c := range []struct {
		name      string
		missing   string
		signature string
		want      string
	}{
		{"missing wire", "wire.go", register, "wire.go"},
		{"missing routes test", "routes_test.go", register, "routes_test.go"},
		{"missing register", "register.go", register, "register.go"},
		{"missing function", "", "func Bind() {}", "func Register"},
		{"wrong parameters", "", "func Register(a, b gin.IRouter) error { return nil }", "func Register"},
		{"wrong result", "", "func Register(gin.IRouter, module.Deps) bool { return false }", "func Register"},
		{"method", "", "func (r router) Register(gin.IRouter, module.Deps) error { return nil }", "func Register"},
		{"complete", "", register, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string][]byte{
				"wire.go":        []byte("package projects"),
				"register.go":    []byte("package projects\n" + c.signature),
				"routes_test.go": []byte("package projects"),
			}
			delete(files, c.missing)
			assertModuleProblems(t, routerModuleProblems("internal/router/projects", files), c.want)
		})
	}
}

func TestDomainModuleDetectsViolations(t *testing.T) {
	const dir = "internal/domain/projects"
	assertModuleProblems(t, domainModuleProblems(dir, []string{"entity.go"}), "errors.go")
	assertModuleProblems(t, domainModuleProblems(dir, []string{"errors.go"}), "entity.go")
	assertModuleProblems(t, domainModuleProblems(dir, []string{"entity.go", "errors.go"}), "")
}

func TestTestPresenceDetectsViolations(t *testing.T) {
	const dir = "internal/services/projects"
	assertModuleProblems(t, testPresenceProblems(dir, []string{"service.go", "ports.go"}), "_test.go")
	assertModuleProblems(t, testPresenceProblems(dir, []string{"service.go", "main_test.go"}), "_test.go")
	assertModuleProblems(t, testPresenceProblems(dir, []string{"service.go", "ports.go", "service_test.go"}), "")
}

func TestMigrationDetectsViolations(t *testing.T) {
	otherMigrations := []string{"20260101000000_project_create_table.up.sql"}
	assertModuleProblems(t, moduleMigrationProblems("projects", true, otherMigrations), "_projects_")
	assertModuleProblems(t, moduleMigrationProblems("projects", false, otherMigrations), "")
	assertModuleProblems(t, moduleMigrationProblems("projects", true, []string{"20260101000000_projects_create_table.up.sql"}), "")
}

func assertModuleProblems(t *testing.T, got []string, want string) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Errorf("got problems %v, want none", got)
		}
		return
	}
	if len(got) != 1 || !strings.Contains(got[0], want) || !strings.Contains(got[0], "docs/adding-a-module.md") {
		t.Errorf("got problems %v, want one mentioning %q and docs/adding-a-module.md", got, want)
	}
}

func moduleProblem(location, rule string) string {
	return location + ": " + rule + ". See docs/adding-a-module.md"
}

func modulesListProblems(src []byte) []string {
	const location = "internal/router/modules.go"
	const rule = "declare a static var modules = []module.Entry{...}"
	file, err := parser.ParseFile(token.NewFileSet(), location, src, 0)
	if err != nil {
		return []string{moduleProblem(location, fmt.Sprintf("%s (parse error: %v)", rule, err))}
	}
	list, ok := ast.Unparen(modulesInitializer(file)).(*ast.CompositeLit)
	if !ok || types.ExprString(list.Type) != "[]module.Entry" {
		return []string{moduleProblem(location, rule)}
	}
	var problems []string
	for i, entry := range list.Elts {
		if !usesModuleRegistrar(entry) {
			problems = append(problems, moduleProblem(location, fmt.Sprintf("entry %d must use Register: router<m>.Register for its module name", i+1)))
		}
	}
	return problems
}

func modulesInitializer(file *ast.File) ast.Expr {
	for _, decl := range file.Decls {
		vars, ok := decl.(*ast.GenDecl)
		if !ok || vars.Tok != token.VAR {
			continue
		}
		for _, spec := range vars.Specs {
			values := spec.(*ast.ValueSpec)
			for i, name := range values.Names {
				if name.Name == "modules" && i < len(values.Values) {
					return values.Values[i]
				}
			}
		}
	}
	return nil
}

func usesModuleRegistrar(expr ast.Expr) bool {
	entry, ok := ast.Unparen(expr).(*ast.CompositeLit)
	if !ok {
		return false
	}
	var name, register string
	for _, field := range entry.Elts {
		pair, ok := field.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		switch types.ExprString(pair.Key) {
		case "Name":
			name, _ = strconv.Unquote(types.ExprString(ast.Unparen(pair.Value)))
		case "Register":
			register = types.ExprString(ast.Unparen(pair.Value))
		}
	}
	return name != "" && register == "router"+name+".Register"
}

func routerModuleProblems(dir string, files map[string][]byte) []string {
	var problems []string
	for _, name := range []string{"wire.go", "register.go", "routes_test.go"} {
		if _, ok := files[name]; !ok {
			problems = append(problems, moduleProblem(dir, "router module requires "+name))
		}
	}
	if src, ok := files["register.go"]; ok {
		const rule = "declare func Register(gin.IRouter, module.Deps) error"
		fileName := path.Join(dir, "register.go")
		file, err := parser.ParseFile(token.NewFileSet(), fileName, src, 0)
		if err != nil {
			return append(problems, moduleProblem(fileName, fmt.Sprintf("%s (parse error: %v)", rule, err)))
		}
		if !hasModuleRegister(file) {
			problems = append(problems, moduleProblem(fileName, rule))
		}
	}
	return problems
}

func hasModuleRegister(file *ast.File) bool {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Register" || fn.Recv != nil || fn.Type.TypeParams.NumFields() != 0 {
			continue
		}
		params := fn.Type.Params
		results := resultTypes(fn)
		return len(params.List) == 2 && params.NumFields() == 2 && len(results) == 1 &&
			types.ExprString(ast.Unparen(params.List[0].Type)) == "gin.IRouter" &&
			types.ExprString(ast.Unparen(params.List[1].Type)) == "module.Deps" &&
			types.ExprString(ast.Unparen(results[0])) == "error"
	}
	return false
}

func domainModuleProblems(dir string, names []string) []string {
	var problems []string
	for _, name := range []string{"entity.go", "errors.go"} {
		if !slices.Contains(names, name) {
			problems = append(problems, moduleProblem(dir, "domain module requires "+name))
		}
	}
	return problems
}

func testPresenceProblems(dir string, names []string) []string {
	if slices.ContainsFunc(names, func(name string) bool { return strings.HasSuffix(name, "_test.go") && name != "main_test.go" }) {
		return nil
	}
	return []string{moduleProblem(dir, "module requires at least one _test.go file besides main_test.go")}
}

func moduleMigrationProblems(module string, hasRepository bool, migrationNames []string) []string {
	part := "_" + module + "_"
	if !hasRepository || slices.ContainsFunc(migrationNames, func(name string) bool { return strings.Contains(name, part) }) {
		return nil
	}
	return []string{moduleProblem("internal/router/"+module, "module with a repository requires a migration containing "+part)}
}

func TestModulesListIsStatic(t *testing.T) {
	repo := os.DirFS("../..")
	reportModuleProblems(t, modulesListProblems(readModuleSource(t, repo, "internal/router/modules.go")))
}

func TestRouterModulesHaveTheStandardShape(t *testing.T) {
	repo := os.DirFS("../..")
	for _, dir := range moduleDirs(t, repo, "internal/router") {
		names := moduleFileNames(t, repo, dir)
		files := make(map[string][]byte, len(names))
		for _, name := range names {
			files[name] = nil
			if name == "register.go" {
				files[name] = readModuleSource(t, repo, path.Join(dir, name))
			}
		}
		reportModuleProblems(t, routerModuleProblems(dir, files))
	}
}

func TestDomainModulesHaveEntityAndErrors(t *testing.T) {
	repo := os.DirFS("../..")
	for _, dir := range moduleDirs(t, repo, "internal/domain") {
		reportModuleProblems(t, domainModuleProblems(dir, moduleFileNames(t, repo, dir)))
	}
}

func TestServicesAndHandlersHaveTests(t *testing.T) {
	repo := os.DirFS("../..")
	for _, tree := range []string{"internal/services", "internal/handlers/http"} {
		for _, dir := range moduleDirs(t, repo, tree) {
			reportModuleProblems(t, testPresenceProblems(dir, moduleFileNames(t, repo, dir)))
		}
	}
}

func TestModulesWithARepositoryHaveAMigration(t *testing.T) {
	repo := os.DirFS("../..")
	migrations := moduleFileNames(t, repo, "migrations")
	for _, dir := range moduleDirs(t, repo, "internal/router") {
		name := path.Base(dir)
		repository, err := fs.Stat(repo, path.Join("internal/repositories", name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		reportModuleProblems(t, moduleMigrationProblems(name, err == nil && repository.IsDir(), migrations))
	}
}

func moduleDirs(t *testing.T, repo fs.FS, tree string) []string {
	t.Helper()
	var dirs []string
	for _, entry := range moduleDirEntries(t, repo, tree) {
		dir := path.Join(tree, entry.Name())
		if entry.IsDir() && entry.Name() != sharedName && dir != routerLeaf {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

func moduleFileNames(t *testing.T, repo fs.FS, dir string) []string {
	t.Helper()
	var names []string
	for _, entry := range moduleDirEntries(t, repo, dir) {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func moduleDirEntries(t *testing.T, repo fs.FS, dir string) []fs.DirEntry {
	t.Helper()
	entries, err := fs.ReadDir(repo, dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func readModuleSource(t *testing.T, repo fs.FS, name string) []byte {
	t.Helper()
	source, err := fs.ReadFile(repo, name)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func reportModuleProblems(t *testing.T, problems []string) {
	t.Helper()
	for _, problem := range problems {
		t.Error(problem)
	}
}
