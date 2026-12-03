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
    def __init__(self, path: Path) -> None:
        self.path = path
        self._local = threading.local()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db().executescript(_SCHEMA)
        path.chmod(0o600)

    def _db(self) -> sqlite3.Connection:
        connection: sqlite3.Connection | None = getattr(self._local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.path, isolation_level=None)
            connection.execute("PRAGMA busy_timeout=10000")
            self._local.connection = connection
        return connection

    def add(self, name: str, scope: str = "read") -> str:
        """Create a key and return it. This is the only time it exists in clear text."""
        token = "adv_" + secrets.token_urlsafe(32)
        self._insert(name, scope, token)
        return token

    def _insert(self, name: str, scope: str, token: str) -> None:
        if not _NAME.match(name):
            raise KeyError_("a key name is 1 to 64 letters, digits, dots, dashes or underscores")
        if scope not in SCOPES:
            raise KeyError_(f"scope must be one of: {', '.join(SCOPES)}")
        try:
            self._db().execute(
                "INSERT INTO keys (name, scope, digest, created) VALUES (?, ?, ?, ?)",
                (name, scope, digest_of(token), now_iso()),
            )
        except sqlite3.IntegrityError as error:
            raise KeyError_(f"a key named {name!r} exists already") from error

    def list(self) -> list[Key]:
        rows = self._db().execute("SELECT name, scope, created, revoked FROM keys ORDER BY name")
        return [Key(*row) for row in rows]

    def _active_admins(self) -> int:
        row = (
            self._db()
            .execute("SELECT count(*) FROM keys WHERE scope = 'admin' AND revoked IS NULL")
            .fetchone()
        )
        return int(row[0])

    def revoke(self, name: str, *, force: bool = False) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            row = db.execute("SELECT scope, revoked FROM keys WHERE name = ?", (name,)).fetchone()
            if row is None:
                raise KeyError_(f"there is no key named {name!r}")
            if row[1] is not None:
                raise KeyError_(f"key {name!r} is revoked already")
            if row[0] == "admin" and self._active_admins() == 1 and not force:
                raise KeyError_(
                    f"{name!r} is the last admin key; revoking it locks administration out "
                    "(repeat with --force to do it anyway)"
                )
            db.execute("UPDATE keys SET revoked = ? WHERE name = ?", (now_iso(), name))
            db.execute("COMMIT")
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
        db = self._db()
        row = db.execute(
            "SELECT digest, revoked FROM keys WHERE name = ?", (INITIAL_KEY_NAME,)
        ).fetchone()
        digest = digest_of(token)
        if row is not None and row[1] is None and hmac.compare_digest(row[0], digest):
            return False
        db.execute(
            "INSERT OR REPLACE INTO keys (name, scope, digest, created, revoked) "
            "VALUES (?, 'admin', ?, ?, NULL)",
            (INITIAL_KEY_NAME, digest, now_iso()),
        )
        return True

    def authenticate(self, token: str) -> Key | None:
        """The active key that ``token`` is, compared in constant time against every key."""
        candidate = digest_of(token)
        found: Key | None = None
        rows = self._db().execute(
            "SELECT name, scope, created, revoked, digest FROM keys WHERE revoked IS NULL"
        )
        for name, scope, created, revoked, digest in rows.fetchall():
            if hmac.compare_digest(candidate, digest):
                found = Key(name, scope, created, revoked)
        return found
