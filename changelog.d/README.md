# Pending release notes

For a significant or breaking change, add a uniquely named Markdown file here in the same PR.
Use a PR number if you have one, or a short descriptive name such as
`control-key-rotation.md`. Start with a bullet. Describe the effect on callers and give any
migration steps. For example, a fragment could contain

```markdown
* **control:** Call `persist.node_key()` to read the public key.
  The method replaces the `node_key` field.
```

Use indented continuation lines for details. Leave out headings, versions and dates.
From the repository root, run `python3 scripts/changelog.py preview` to check the entries.
Keep using Conventional Commit titles, including `!` for a breaking change. They determine
the version bump. A fragment alone does not trigger a release.

The [release workflow](../docs/RELEASING.md#changelog-fragments) collects these files in
filename order and removes them in the release PR. Leave `CHANGELOG.md` to that workflow.
