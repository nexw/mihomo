# Ninja feature branch provenance

Upstream: https://github.com/MetaCubeX/mihomo
Integration baseline: v1.19.32, 88dcbf7f1614a67c3b36b848ee3592dfa92ada36
Branch: feat/ninja
Public fork: https://github.com/nexw/mihomo
Go source branch: upstream/Alpha (upstream main is a separate distribution history)

This branch retains upstream Git ancestry and isolates compatibility changes in separate commits. The original development worktree and its private runtime files are not migrated. See NINJA.md for feature documentation. Existing upstream workflows are preserved; feature checks are run locally until publication policy is chosen.

The upstream GPL-3.0 license and source notices are retained. The branch adds a separate outbound/transport and document-scoped node restoration; it does not include proprietary executables or actual subscription material.
