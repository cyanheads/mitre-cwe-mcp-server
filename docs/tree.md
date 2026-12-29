# mitre-cwe-mcp-server - Directory Structure

Generated on: 2026-12-29 04:11:56

```text
mitre-cwe-mcp-server/
├── .claude-plugin/
│   └── plugin.json
├── .codex-plugin/
│   ├── mcp.json
│   └── plugin.json
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   ├── config.yml
│   │   └── feature_request.yml
│   ├── workflows/
│   │   └── codeql.yml
│   ├── CODE_OF_CONDUCT.md
│   ├── CONTRIBUTING.md
│   ├── FUNDING.yml
│   └── SECURITY.md
├── .vscode/
│   ├── extensions.json
│   └── settings.json
├── changelog/
│   ├── 0.1.x/
│   ├── 0.2.x/
│   ├── 0.3.x/
│   └── template.md
├── docs/
│   └── design.md
├── framework-skills/
│   ├── add-app-tool/
│   │   └── SKILL.md
│   ├── add-prompt/
│   │   └── SKILL.md
│   ├── add-resource/
│   │   └── SKILL.md
│   ├── add-service/
│   │   └── SKILL.md
│   ├── add-skill/
│   │   └── SKILL.md
│   ├── add-test/
│   │   └── SKILL.md
│   ├── add-tool/
│   │   └── SKILL.md
│   ├── api-auth/
│   │   └── SKILL.md
│   ├── api-canvas/
│   │   └── SKILL.md
│   ├── api-config/
│   │   └── SKILL.md
│   ├── api-context/
│   │   └── SKILL.md
│   ├── api-errors/
│   │   └── SKILL.md
│   ├── api-linter/
│   │   └── SKILL.md
│   ├── api-mirror/
│   │   └── SKILL.md
│   ├── api-services/
│   │   ├── references/
│   │   │   ├── graph.md
│   │   │   ├── llm.md
│   │   │   └── speech.md
│   │   └── SKILL.md
│   ├── api-telemetry/
│   │   └── SKILL.md
│   ├── api-testing/
│   │   └── SKILL.md
│   ├── api-utils/
│   │   ├── references/
│   │   │   ├── formatting.md
│   │   │   ├── parsing.md
│   │   │   └── security.md
│   │   └── SKILL.md
│   ├── api-workers/
│   │   └── SKILL.md
│   ├── code-simplifier/
│   │   └── SKILL.md
│   ├── design-mcp-server/
│   │   └── SKILL.md
│   ├── field-test/
│   │   └── SKILL.md
│   ├── git-wrapup/
│   │   └── SKILL.md
│   ├── maintenance/
│   │   └── SKILL.md
│   ├── orchestrations/
│   │   ├── workflows/
│   │   │   ├── field-test-fix.md
│   │   │   ├── fix-wrapup-release.md
│   │   │   ├── greenfield-build.md
│   │   │   └── maintenance-release.md
│   │   └── SKILL.md
│   ├── polish-docs-meta/
│   │   ├── references/
│   │   │   ├── agent-protocol.md
│   │   │   ├── package-meta.md
│   │   │   ├── readme.md
│   │   │   └── server-json.md
│   │   └── SKILL.md
│   ├── release-and-publish/
│   │   └── SKILL.md
│   ├── release-pr-review/
│   │   └── SKILL.md
│   ├── report-issue-framework/
│   │   └── SKILL.md
│   ├── report-issue-local/
│   │   └── SKILL.md
│   ├── security-pass/
│   │   └── SKILL.md
│   ├── setup/
│   │   └── SKILL.md
│   ├── techniques/
│   │   ├── references/
│   │   │   └── outline-on-overflow.md
│   │   └── SKILL.md
│   └── tool-defs-analysis/
│       └── SKILL.md
├── scripts/
│   ├── build-changelog.ts
│   ├── build.ts
│   ├── check-dependency-specifiers.ts
│   ├── check-docs-sync.ts
│   ├── check-framework-antipatterns.ts
│   ├── check-skill-versions.ts
│   ├── check-skills-sync.ts
│   ├── clean-mcpb.ts
│   ├── clean.ts
│   ├── devcheck.ts
│   ├── install-otel.ts
│   ├── lint-mcp.ts
│   ├── lint-packaging.ts
│   ├── list-skills.ts
│   ├── release-github.ts
│   └── tree.ts
├── skills/
│   └── mitre-cwe-guide/
│       └── SKILL.md
├── src/
│   ├── config/
│   │   └── server-config.ts
│   ├── mcp-server/
│   │   └── tools/
│   │       ├── definitions/
│   │       │   ├── cwe-get-attack-pattern.tool.ts
│   │       │   ├── cwe-get-hierarchy.tool.ts
│   │       │   ├── cwe-get-view.tool.ts
│   │       │   ├── cwe-get-weakness.tool.ts
│   │       │   ├── cwe-list-reference.tool.ts
│   │       │   ├── cwe-search-attack-patterns.tool.ts
│   │       │   └── cwe-search-weaknesses.tool.ts
│   │       ├── catalog-schemas.ts
│   │       ├── detail-projection.ts
│   │       ├── shared.ts
│   │       └── top25-rankings.ts
│   ├── services/
│   │   ├── catalog/
│   │   │   ├── acquisition.ts
│   │   │   ├── catalog-cache.ts
│   │   │   ├── catalog-index.ts
│   │   │   ├── catalog-service.ts
│   │   │   ├── hierarchy-service.ts
│   │   │   ├── markdown-escape.ts
│   │   │   ├── search-matcher.ts
│   │   │   ├── types.ts
│   │   │   ├── view-filter.ts
│   │   │   └── xml-normalization.ts
│   │   └── index.ts
│   └── index.ts
├── tests/
│   ├── config/
│   │   └── server-config.test.ts
│   ├── fixtures/
│   │   ├── catalog/
│   │   │   ├── capec-normalization.xml
│   │   │   ├── cwe-normalization.xml
│   │   │   └── cwe-schema8.xml
│   │   └── hierarchy/
│   │       ├── cwe-1003-children-view-1003-viewid.json
│   │       ├── cwe-1003-children-view-1003.json
│   │       ├── cwe-1194-children-view-1194.json
│   │       ├── cwe-20-ancestors-primary.json
│   │       ├── cwe-20-descendants.json
│   │       ├── cwe-2000-children-view-2000-excerpt.json
│   │       ├── cwe-284-parents.json
│   │       ├── cwe-79-ancestors-primary.json
│   │       └── cwe-79-parents.json
│   ├── helpers/
│   │   ├── commonmark.ts
│   │   ├── cpu-timing.ts
│   │   └── property-runs.ts
│   ├── scripts/
│   │   └── bundle-agent-docs.test.ts
│   ├── services/
│   │   └── catalog/
│   │       ├── acquisition.test.ts
│   │       ├── catalog-index.test.ts
│   │       ├── catalog-service.test.ts
│   │       ├── hierarchy-service.test.ts
│   │       ├── markdown-escape.test.ts
│   │       ├── schema-compatibility.test.ts
│   │       ├── view-filter.test.ts
│   │       └── xml-normalization.test.ts
│   └── tools/
│       ├── count-pagination.test.ts
│       ├── detail-contract.test.ts
│       ├── hierarchy-contract.test.ts
│       ├── link-format.test.ts
│       ├── list-contract.test.ts
│       ├── schema8-contract.test.ts
│       └── view-sources.test.ts
├── .dockerignore
├── .env.example
├── .gitattributes
├── .gitignore
├── .mcpbignore
├── AGENTS.md
├── biome.json
├── bun.lock
├── bunfig.toml
├── CHANGELOG.md
├── CITATION.cff
├── CLAUDE.md
├── devcheck.config.json
├── Dockerfile
├── LICENSE
├── manifest.json
├── mcp.json
├── package.json
├── plugin.json
├── README.md
├── server.json
├── THIRD_PARTY_NOTICES.md
├── tsconfig.build.json
├── tsconfig.json
├── tsconfig.scripts.json
└── vitest.config.ts
```

_Note: This tree excludes files and directories matched by .gitignore and default patterns._
