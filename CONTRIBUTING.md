# Contributing to `safedok`

Thank you for contributing to `safedok`.

## Guidelines

1. **Zero-Disk & Zero-Echo:** never write resolved secrets to temporary files or `.env` files, and
   never log plaintext secret values, bearer tokens, master keys, or TOTP seeds.
2. **Fail-Closed Defaults:** new RBAC rules, auth hooks, and MCP options must deny access (and redact
   previews) unless explicitly authorized.
3. **Respect Ecosystem Boundaries:** do not re-implement `Sysruna/ufq-id` cryptography, one-shot
   `Sysruna/syncdok` drops, or non-custodial `Sysruna/vroker` relay logic inside `safedok`.
4. **Zero Private Leaks:** never commit real credentials, keys, private IPs, or personal domains.
5. **Apache-2.0 & DCO:** sign off every commit with `git commit -s`.

## Local development & tests

```bash
pip install -r requirements.txt
python3 -m py_compile safedok/*.py tests/*.py
python3 -m unittest discover -s tests -v
```

## Pull request checklist

- [ ] Unit tests and syntax checks pass locally and in CI
- [ ] Sensitive files remain `0600` and token comparisons remain timing-safe
- [ ] No plaintext secrets or internal identifiers appear in code, tests, docs, or logs
- [ ] Commit signed off with DCO (`git commit -s`)
