"""PostgreSQL authentication storage under its dedicated platform role."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from uuid import UUID

from riswan_platform.authorization.enforcement import AccessDenied
from riswan_platform.data_protection import ProtectionDenied
from riswan_platform.identity.models import ProviderUnavailable
from riswan_platform.identity.principal import require_principal

from .audit_cursor import issue_cursor, read_cursor
from .identity_repository import IdentityConnection, IdentityRepository


class _IdentityQueries:
    def __init__(self, cursor: Any):
        self._cursor = cursor

    def execute(self, statement: str, parameters: tuple[Any, ...] = ()) -> Any:
        # Only the repository's static SQL enters this adapter. Values stay bound.
        return self._cursor.execute(statement.replace("?", "%s"), parameters)


class PostgresIdentityRepository(IdentityRepository):
    def __init__(self, pool: Any):
        self._pool = pool
        with pool.connection() as db:
            row = db.execute("""
                SELECT current_user = 'riswan_identity_runtime', NOT r.rolsuper,
                       NOT r.rolbypassrls, NOT r.rolcreaterole, NOT r.rolcreatedb,
                       NOT pg_has_role('riswan_runtime', 'MEMBER'),
                       NOT pg_has_role(n.nspowner, 'MEMBER')
                FROM pg_catalog.pg_roles r
                JOIN pg_catalog.pg_namespace n ON n.nspname = 'riswan_auth'
                WHERE r.rolname = current_user
            """).fetchone()
            if row != (True,) * 7:
                raise ProtectionDenied("Invalid PostgreSQL identity runtime role or schema.")

    @contextmanager
    def _connect(self) -> Iterator[IdentityConnection]:
        from psycopg import Error
        from psycopg.rows import dict_row
        from psycopg_pool import PoolClosed, PoolTimeout

        try:
            with self._pool.connection() as db, db.transaction():
                db.execute("SET LOCAL search_path = riswan_auth, pg_catalog, pg_temp")
                with db.cursor(row_factory=dict_row) as cursor:
                    yield _IdentityQueries(cursor)
        except (Error, PoolClosed, PoolTimeout) as exc:
            raise ProviderUnavailable("Identity storage unavailable.") from exc

    def _begin_write(self, db: IdentityConnection) -> None:
        # Preserve the SQLite writer ordering for identity resolution, revocation and audit.
        db.execute("SELECT pg_catalog.pg_advisory_xact_lock(947061)")

    @contextmanager
    def workload_guard(self, actor: UUID) -> Iterator[bool]:
        """Order workload disablement against short authorized control and product writes."""
        with self._connect() as db:
            self._begin_write(db)
            active = db.execute(
                """SELECT 1 FROM identities WHERE id = ? AND status = 'active'
                AND kind IN ('service', 'integration')""",
                (str(actor),),
            ).fetchone()
            yield active is not None

    def authentication_history(
        self, *, before: str | None = None, limit: int = 25
    ) -> tuple[list[dict[str, object]], str | None]:
        """Read only the current MFA browser principal's own authentication history."""
        principal = require_principal()
        if not principal.mfa_verified or principal.session_id is None:
            raise AccessDenied
        if not 1 <= limit <= 100:
            raise ValueError("Invalid audit limit.")
        actor = str(principal.identity.identity_id)
        scope = ("identity-self-audit", actor, str(principal.session_id), "ordinal:desc")
        position = int(read_cursor(before, scope)) if before is not None else None
        with self._connect() as db:
            self._begin_write(db)
            active = db.execute(
                """SELECT 1 FROM identities i JOIN identity_sessions s ON s.identity_id = i.id
                WHERE i.id = ? AND i.status = 'active' AND s.id = ?
                AND s.mfa = 1 AND s.revoked IS NULL AND s.expires > extract(epoch FROM clock_timestamp())""",
                (actor, str(principal.session_id)),
            ).fetchone()
            if active is None:
                raise AccessDenied
            db.execute("SELECT set_config('riswan.identity_audit_actor', ?, true)", (actor,))
            rows = db.execute(
                """SELECT ordinal, event_type, identity_type, method, mfa, request_id, outcome, occurred
                FROM authentication_events WHERE actor_id = ?
                AND (?::bigint IS NULL OR ordinal < ?)
                ORDER BY ordinal DESC LIMIT ?""",
                (actor, position, position, limit + 1),
            ).fetchall()
        next_before = issue_cursor(rows[limit - 1]["ordinal"], scope) if len(rows) > limit else None
        return [dict(row) for row in rows[:limit]], next_before
