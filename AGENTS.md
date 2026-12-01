# starter-kit

Go service TEMPLATE (gin + GORM/Postgres) that every new project copies. It is built on `github.com/zazhedho/{authkit,gokit,logus}`. Treat it as a project starting from zero: no legacy or adoption code.

## Working rules (owner decisions)
- **Never read `.env` files.** Use fake values in throwaway shells or containers. Run anything that loads config from a `git archive` copy, which has no `.env`.
- **Git and pull requests.**
  - Branch from an up-to-date `main` and open a PR; `main` is protected and nothing is pushed to it directly.
  - Use Conventional Commits with no attribution lines.
  - Stage files by path; `git add -A`, `--all` and `.` are not allowed.
  - Never use `git stash`.
- **Merge only when every CI check is green, including `zero-issues`:**
  - **SonarCloud must have 0 open issues and 0 hotspots to review**, on the PR and on `main`.
  - Fix issues for real. Use `// NOSONAR <rule> <reason>` only for a proven false positive.
- **Dependencies.**
  - Keep them on the latest versions: `go get -u ./... && go mod tidy`.
  - Write the Go version as the minor line only: `go 1.27` with no toolchain line, and `golang:1.27-alpine` for Docker. Move to the next minor when it ships.
- **Comments.**
  - Write none unless one is truly needed: a security reason, a library or protocol quirk, or an ordering or concurrency rule the code cannot show.
  - Keep each one to 1–2 lines.
  - Do not write doc comments that restate the declaration, narrative comments or section dividers. Prefer clearer names or a small function.
- **README.** It must stand alone: no history, no "upgrading from" sections, no "see another project's README". Migration notes go in the GitHub Release.

## Template rules
- **Layout and rules:** see the README and `docs/adding-a-module.md`. The worked example there must match the reference modules (`location`, `media`) and must compile.
- **Code layout.**
  - Modules use `internal/{domain,dto,services,repositories}/<module>`, `internal/handlers/http/<module>` (handler plus `ports.go`), `internal/router/<module>/{wire.go,register.go}` and `internal/config/<module>.go`.
  - `internal/router/modules.go` lists the mounted modules.
  - Domain packages use `entity.go` and `errors.go`.
  - Handlers map errors through one `<module>ErrorResponse` and a `fail` helper over `internal/handlers/http/shared`, logging 4xx at WARN and 5xx at ERROR.
- **Architecture guards** in `internal/architecture` check imports, aliases, package names, constructors, fatal calls, panic, comment length (at most 2 lines), restating comments, and the structural rules under [Hard rules for agents](#hard-rules-for-agents).
- **Ownership.** Acting on one's own data needs no permission. Acting on others' data needs `<resource>:<action>_any`, checked with `Auth()` + `LoadPermissions()` + `ScopeFrom(ctx).Has(...)`. A forbidden row answers 404.
- **Migrations.**
  - Names follow `migrations/<UTC YYYYMMDDHHMMSS>_<module>_<change>.{up,down}.sql`. While unreleased, change the existing files instead of adding new ones.
  - Seed permissions with `ON CONFLICT (name) WHERE deleted_at IS NULL`.
- **Config.**
  - Read only through `gokit.GetEnv`, with errors from `gokit.EnvErrors()`.
  - Environment variables win over remote config.
  - Placeholder secrets fail startup outside development.
- **Network.**
  - No proxy is trusted by default; deployments behind a proxy set `TRUSTED_PROXIES`.
  - CORS is open (`*`).
  - The default `LOCATION_SERVICE_BASE_URL` is the owner's maintained service.
- **Docs.** `.env.example`, `docs/modules/*.md` and the single Postman collection (`docs/postman/starter-kit.postman_collection.json`, checked with `jq empty`) must match the code.
- **Tests and checks.**
  - Postgres tests run when `STARTER_KIT_TEST_DATABASE_URL` is set; CI runs them.
  - Before a release, also run `go run ./cmd/api -migrate-only` against an empty database and `docker build .`, both from a `git archive` copy that has no `.env`.
- **Gate:** `go build ./... && go vet ./... && go test -race -count=1 ./... && make lint` (0 issues), and `gofmt -l .` empty.

## Hard rules for agents

- NEVER edit template-owned files to fit a module. Every file outside the module's own folders and the numbered shared edit points in [docs/adding-a-module.md](docs/adding-a-module.md) is template-owned.
- NEVER add files to the `internal/router` root package.
- NEVER edit, skip, or weaken these files to make code pass.
  - `internal/architecture/`, including `internal/architecture/router_test.go` and `internal/architecture/modules_test.go`
  - `internal/router/{router.go,router_test.go,routes_test.go}`, `internal/router/module/`, `internal/testutil/routertest/`, `.golangci.yml`, `.github/workflows/*`, `.sonarcloud.properties`, and `AGENTS.md`
- MUST stop and ask the owner when a rule blocks the work. NEVER work around a rule.
- MUST follow [docs/adding-a-module.md](docs/adding-a-module.md) step by step. Use media as the reference.
- NEVER share wiring or services between modules. Follow [Depending on another module's data](docs/adding-a-module.md#depending-on-another-modules-data).
- MUST satisfy these architecture guards.
  - `TestRouterRootHasOnlyRequiredFiles`
  - `TestRouterRootDoesNotImportRepositories`
  - `TestModulesListIsStatic`
  - `TestRouterModulesHaveTheStandardShape`
  - `TestDomainModulesHaveEntityAndErrors`
  - `TestServicesAndHandlersHaveTests`
  - `TestModulesWithARepositoryHaveAMigration`

## Process

- MUST design each feature before building it.
- MUST write a plan before starting multi-step work.
- MUST write a failing test before changing behavior. Run it and confirm the expected failure. Run it again after the change and confirm it passes.
- MUST find the root cause before applying a fix.
- MUST run the required checks and inspect their output before claiming completion.
- MUST get an independent review before merging.
- MUST get a security review when a change touches authentication, permissions, input handling, secrets, or infrastructure.
- Batch changes so each repo gets one release.

## Definition of done

- MUST pass the full gate above. Paste its output in the handoff.
- MUST keep `docs/modules/<m>.md` and the Postman collection in sync with the module. Run `jq empty docs/postman/starter-kit.postman_collection.json`.
- MUST add service tests with fakes, handler tests, and `internal/router/<m>/routes_test.go`.
- MUST add repository integration tests using `pgtest` when the module has a repository. These run when `STARTER_KIT_TEST_DATABASE_URL` is set.
- MUST add domain tests when the domain has logic.
- NEVER add code to a `shared` package until a second module needs it.
