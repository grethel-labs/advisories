"""API keys: one per client, stored as SHA-256 digests, never in clear text."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from advisories.timeutil import now_iso

SCOPES = ("read", "admin")
INITIAL_KEY_NAME = "initial"
MIN_SUPPLIED_KEY_LENGTH = 24
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    name TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    digest TEXT NOT NULL,
    created TEXT NOT NULL,
    revoked TEXT
) WITHOUT ROWID;
"""


class KeyError_(Exception):  # noqa: N801 - the plain name would shadow the builtin
    """A key operation was refused."""


@dataclass(frozen=True)
class Key:
    name: str
    scope: str
    created: str
    revoked: str | None

    @property
    def is_admin(self) -> bool:
        return self.scope == "admin"


def digest_of(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class KeyStore:
    """The key file. One connection, used by one thread at a time."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.executescript(_SCHEMA)
        path.chmod(0o600)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def add(self, name: str, scope: str = "read") -> str:
        """Create a key and return it. This is the only time it exists in clear text."""
        token = "adv_" + secrets.token_urlsafe(32)
        if not _NAME.match(name):
            raise KeyError_("a key name is 1 to 64 letters, digits, dots, dashes or underscores")
        if scope not in SCOPES:
            raise KeyError_(f"scope must be one of: {', '.join(SCOPES)}")
        try:
            with self._lock:
                self._db.execute(
                    "INSERT INTO keys (name, scope, digest, created) VALUES (?, ?, ?, ?)",
                    (name, scope, digest_of(token), now_iso()),
                )
        except sqlite3.IntegrityError as error:
            raise KeyError_(f"a key named {name!r} exists already") from error
        return token

    def list(self) -> list[Key]:
        with self._lock:
            rows = self._db.execute(
                "SELECT name, scope, created, revoked FROM keys ORDER BY name"
            ).fetchall()
        return [Key(*row) for row in rows]

    def revoke(
        self,
        name: str,
        *,
        force: bool = False,
        scope: str | None = None,
        missing_ok: bool = False,
    ) -> bool:
        """Switch a key off. The last active admin key goes only with ``force``.

        With ``scope`` only a key of that scope is switched off; any other is refused and
        stays as it is. With ``missing_ok`` a key that does not exist or is revoked
        already is not an error, so that a caller can repeat the request until it knows
        it was heard.
        Returns whether a key was switched off now.
        """
        with self._lock:
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT scope, revoked FROM keys WHERE name = ?", (name,)
                ).fetchone()
                if row is None:
                    if missing_ok:
                        db.execute("ROLLBACK")
                        return False
                    raise KeyError_(f"there is no key named {name!r}")
                if scope is not None and row[0] != scope:
                    raise KeyError_(
                        f"key {name!r} has the scope {row[0]}, not {scope}; it is not revoked"
                    )
                if row[1] is not None:
                    if missing_ok:
                        db.execute("ROLLBACK")
                        return False
                    raise KeyError_(f"key {name!r} is revoked already")
                admins = db.execute(
                    "SELECT count(*) FROM keys WHERE scope = 'admin' AND revoked IS NULL"
                ).fetchone()[0]
                if row[0] == "admin" and admins == 1 and not force:
                    raise KeyError_(
                        f"{name!r} is the last admin key; revoking it locks administration out "
                        "(repeat with --force to do it anyway)"
                    )
                db.execute("UPDATE keys SET revoked = ? WHERE name = ?", (now_iso(), name))
                db.execute("COMMIT")
                return True
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def ensure_initial(self, token: str) -> bool:
        """Install the key an orchestrator supplied, as the admin key ``initial``.

        Returns True if the stored key changed. A different value replaces the
        previous initial key, so that rotating the secret needs only a restart.
        """
        if len(token) < MIN_SUPPLIED_KEY_LENGTH:
            raise KeyError_(
                f"the initial key must have at least {MIN_SUPPLIED_KEY_LENGTH} characters"
            )
        digest = digest_of(token)
        with self._lock:
            row = self._db.execute(
                "SELECT digest, revoked FROM keys WHERE name = ?", (INITIAL_KEY_NAME,)
            ).fetchone()
            if row is not None and row[1] is None and hmac.compare_digest(row[0], digest):
                return False
            self._db.execute(
                "INSERT OR REPLACE INTO keys (name, scope, digest, created, revoked) "
                "VALUES (?, 'admin', ?, ?, NULL)",
                (INITIAL_KEY_NAME, digest, now_iso()),
            )
        return True

    def authenticate(self, token: str) -> Key | None:
        """The active key that ``token`` is, compared in constant time against every key."""
        candidate = digest_of(token)
        found: Key | None = None
        with self._lock:
            rows = self._db.execute(
                "SELECT name, scope, created, revoked, digest FROM keys WHERE revoked IS NULL"
            ).fetchall()
        for name, scope, created, revoked, digest in rows:
            if hmac.compare_digest(candidate, digest):
                found = Key(name, scope, created, revoked)
        return found
