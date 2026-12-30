# Gatekeeper engineering rules

- Use English throughout the repository. Follow Guardian TDD. Observe a failing test before production changes. Treat warnings as errors. Document each new dependency in docs/adr/ before adoption.
- Branch from develop using feature/GK-<n>-<slug>, fix/, chore/ or spike/. Use Conventional Commits. Never commit or push directly to main or develop, force push, or bypass hooks.
- Open a PR into develop. Require up-to-date green checks, review the diff and squash merge. Release via a develop to main PR with a merge commit and tag vX.Y.Z. Visibility is the owner's call; sessions never change repository settings.
- Never access or commit .env* except .env.example, *.pem, *.key, *.p12, *.cer or config.local.json. Use example templates with placeholders. Keep production credentials and DNS logs outside Git and CI artifacts.
- Install hooks per README. Verify each PR manually against tooling/github/ruleset-*.json until GitHub enforcement is available. Local hooks and Actions cannot enforce remote branch protection or stop secrets before upload from other clones.
- For Swift integrations use async/await, actors and AsyncStream. Wrap callback APIs at the boundary. Avoid force unwraps and try!.
