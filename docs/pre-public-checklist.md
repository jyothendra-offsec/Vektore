# Pre-public checklist

Run through this before making the repository public, and again before any
release. Commands assume you are at the repository root.

## No engagement or client data

- [ ] No real hostnames, IPs, usernames, passwords, or hashes anywhere in the
      tree. Test fixtures are synthetic, or published samples with a license.

      ```
      git grep -nE '[0-9]{1,3}(\.[0-9]{1,3}){3}' -- tests docs src | grep -v fixtures
      ```

- [ ] `incoming/` is empty of anything you have not cleared, is git-ignored, and
      has never been committed.

      ```
      git ls-files incoming/        # expect no output
      git log --all --oneline -- incoming/   # expect no output
      ```

- [ ] No engagement databases or evidence are tracked.

      ```
      git ls-files data/            # expect no output
      ```

## No personal or author data

- [ ] No personal email addresses in tracked files. The copyright line in
      `LICENSE` is intentional; nothing else should carry a personal address.

      ```
      git grep -niE '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' -- . ':(exclude)uv.lock' | grep -vi noreply
      ```

- [ ] Commit author name and email are what you intend to publish.

      ```
      git log --format='%an <%ae>' | sort -u
      ```

## Licensing and attribution

- [ ] `LICENSE` (Apache-2.0) and `NOTICE` are present and correct.
- [ ] Every third-party fixture has a `README` naming its source, copyright, and
      license (see `tests/fixtures/third_party/`).

## It still works

- [ ] `uv sync && uv run pytest` is green.
- [ ] `uv run ruff check . && uv run ruff format --check .` is clean.
- [ ] `uv run python scripts/demo.py` builds the demo engagement, and the
      coverage page renders.
- [ ] CI is green, including the Docker build.

## Docs

- [ ] `README.md`, `CONTRIBUTING.md`, and `SECURITY.md` are accurate and carry
      no leftover placeholders.
- [ ] The coverage screenshot in `docs/img/` matches the current UI.
