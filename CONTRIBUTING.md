# Contributing

Thank you for your interest in contributing to redis-okta.

This package follows the contribution process of redis-py. Please read the
[redis-py contributing guide](https://github.com/redis/redis-py/blob/master/CONTRIBUTING.md)
first. The notes below cover what is specific to this repository.

## The development environment

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r dev_requirements.txt
pip install -e .
```

redis-okta needs a redis-py version that has
`redis.auth.token_credential_provider`. If that version has not been released
yet, install redis-py from its repository:

```bash
pip install "redis @ git+https://github.com/redis/redis-py@master"
```

## Testing

```bash
pytest
```

- **Unit tests** (`tests/test_cred_provider.py`) run the Okta Client SDK against
  a stand-in for Okta. They need no network access and no Okta account.
- **Integration tests** (`tests/test_integration.py`) need a real Okta
  authorization server and a Redis database that accepts its tokens. They are
  skipped unless the environment variables described at the top of that file
  are set.

Every behavior change needs tests. The provider is used by both the sync and
the asyncio client, so cover both where the change affects them.

## Linting

```bash
ruff check .
ruff format --check .
```

The lint rules are the same as in redis-py. Docstrings follow the Google style
and do not repeat type hints.

## Pull request process

- Write the PR title as one sentence in the imperative mood that describes the
  user-visible change. A conventional prefix such as `fix:` or `feat:` is
  common but optional.
- Explain what changed and why, and link the issue the PR fixes.
- Update the docstrings and `README.md` when you change or add public API.

## Security and license

- Report security vulnerabilities as described in the
  [security policy](SECURITY.md).
- redis-okta is released under the [MIT license](LICENSE).
