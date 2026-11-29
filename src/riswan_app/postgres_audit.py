"""Bounded reads of existing tenant administration audit events."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import parse_qsl
from uuid import UUID

from riswan_platform.authorization import Permission
from riswan_platform.authorization.enforcement import AccessDenied
from riswan_platform.secrets import SecretAccessEvent

from .audit_cursor import issue_cursor, read_cursor
from .secrets import Secrets
from .tenancy import Tenancy


@dataclass(frozen=True, slots=True)
class TenantAuditQuery:
    before: str | None = None
    limit: int = 25
    request_id: str | None = None
    actor_id: UUID | None = None
    operation: str | None = None
    resource: str | None = None
    start: datetime | None = None
    end: datetime | None = None

    @classmethod
    def parse(cls, query: str) -> "TenantAuditQuery":
        if len(query) > 1024:
            raise ValueError("Invalid audit filter.")
        pairs = parse_qsl(query, strict_parsing=True, max_num_fields=8, keep_blank_values=True)
        options = dict(pairs)
        if len(pairs) != len(options) or options.keys() - {
            "before",
            "limit",
            "request_id",
            "actor_id",
            "operation",
            "resource",
            "start",
            "end",
        }:
            raise ValueError("Invalid audit filter.")
        limit = int(options.get("limit", "25"))
        if not 1 <= limit <= 100:
            raise ValueError("Invalid audit limit.")
        for name, pattern in (
            ("request_id", r"[A-Za-z0-9_-]{1,64}"),
            ("operation", r"[a-z][a-z0-9_.]{0,95}"),
            ("resource", r"[A-Za-z0-9_.:-]{1,128}"),
        ):
            if name in options and not re.fullmatch(pattern, options[name]):
                raise ValueError("Invalid audit filter.")
        start = _instant(options["start"]) if "start" in options else None
        end = _instant(options["end"]) if "end" in options else None
        if start is not None and end is not None and start >= end:
            raise ValueError("Invalid audit time range.")
        return cls(
            before=options.get("before"),
            limit=limit,
            request_id=options.get("request_id"),
            actor_id=UUID(options["actor_id"]) if "actor_id" in options else None,
            operation=options.get("operation"),
            resource=options.get("resource"),
            start=start,
            end=end,
        )


def _instant(value: str) -> datetime:
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        raise ValueError("Audit time requires a UTC offset.")
    try:
        return instant.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError("Audit time is outside the supported range.") from exc


def tenant_timeline(
    tenancy: Tenancy,
    principal,
    organization: UUID,
    request_id: str,
    query: TenantAuditQuery,
):
    repo = tenancy.authorization
    if repo.initializes_sqlite_schema:
        raise AccessDenied
    with repo.transaction():
        org, actor = tenancy._admin(
            principal, organization, request_id, permission=Permission.AUDIT_READ
        )
        tenant = str(org.tenant_id)
        with repo._connection() as db:
            db.execute("SELECT set_config('riswan.audit_read_tenant', ?, true)", (tenant,))
            filters = (
                query.request_id,
                str(query.actor_id) if query.actor_id else None,
                query.operation,
                query.resource,
                query.start,
                query.end,
            )
            scope = (
                "tenant-audit",
                "platform",
                tenant,
                str(organization),
                str(actor),
                "AUDIT_READ",
                "occurred_at,id:desc",
                *filters,
            )
            args = (tenant, *(value for item in filters for value in (item, item)))
            cursor = None
            if query.before is not None:
                cursor = db.execute(
                    """SELECT occurred_at, id FROM organization_audit_events
                    WHERE tenant_id = ? AND id = ?
                    AND (?::text IS NULL OR request_id = ?)
                    AND (?::text IS NULL OR actor_id = ?)
                    AND (?::text IS NULL OR event = ?)
                    AND (?::text IS NULL OR target = ?)
                    AND (?::timestamptz IS NULL OR occurred_at::timestamptz >= ?)
                    AND (?::timestamptz IS NULL OR occurred_at::timestamptz < ?)""",
                    (tenant, read_cursor(query.before, scope), *args[1:]),
                ).fetchone()
                if cursor is None:
                    raise AccessDenied
            rows = db.execute(
                """SELECT id, actor_id, event, target, occurred_at, request_id
                FROM organization_audit_events WHERE tenant_id = ?
                AND (?::text IS NULL OR request_id = ?)
                AND (?::text IS NULL OR actor_id = ?)
                AND (?::text IS NULL OR event = ?)
                AND (?::text IS NULL OR target = ?)
                AND (?::timestamptz IS NULL OR occurred_at::timestamptz >= ?)
                AND (?::timestamptz IS NULL OR occurred_at::timestamptz < ?)
                AND (?::text IS NULL OR (occurred_at, id) < (?, ?))
                ORDER BY occurred_at DESC, id DESC LIMIT ?""",
                (*args, cursor[0] if cursor else None, *(cursor or (None, None)), query.limit + 1),
            ).fetchall()
    fields = ("id", "actor_id", "event", "target", "occurred_at", "request_id")
    return {
        "events": [dict(zip(fields, row, strict=True)) for row in rows[: query.limit]],
        "next_before": issue_cursor(rows[query.limit - 1][0], scope)
        if len(rows) > query.limit
        else None,
    }


CREDENTIAL_AUDIT_SQL = """WITH scoped AS (
    SELECT sequence, event::jsonb AS data FROM secret_access_events
    WHERE tenant_id = ? AND product = ? AND secret_id = ?
    AND (
        event::jsonb->>'integration_id' = ?
        OR (event::jsonb->>'integration_id' IS NULL
            AND event::jsonb->>'action' IN ('credential.lease', 'credential.lease.denied'))
    )
    AND left(event::jsonb->>'action', 11) = 'credential.'
    AND (?::text IS NULL OR event::jsonb->>'actor_id' = ?)
    AND (?::text IS NULL OR event::jsonb->>'action' = ?)
    AND (?::text IS NULL OR event::jsonb->>'outcome' = ?)
    AND (?::text IS NULL OR event::jsonb->>'request_id' = ?)
    AND (?::text IS NULL OR event::jsonb->>'correlation_id' = ?)
    AND (?::timestamptz IS NULL OR (event::jsonb->>'occurred_at')::timestamptz >= ?)
    AND (?::timestamptz IS NULL OR (event::jsonb->>'occurred_at')::timestamptz < ?)
)
SELECT data FROM scoped
WHERE (?::text IS NULL OR sequence < (
    SELECT sequence FROM scoped WHERE data->>'id' = ?
))
ORDER BY sequence DESC LIMIT ?"""


@dataclass(frozen=True, slots=True)
class CredentialAuditQuery:
    workload_id: UUID | None = None
    action: str | None = None
    outcome: str | None = None
    request_id: str | None = None
    correlation_id: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    before: str | None = None
    limit: int = 25


def credential_timeline(
    service: Secrets, integration_id: UUID, query: CredentialAuditQuery
) -> tuple[list[SecretAccessEvent], str | None]:
    """Read integration credential evidence under current product and secret-audit authority."""
    if service.repository.initializes_sqlite_schema:
        raise AccessDenied
    if not 1 <= query.limit <= 100:
        raise ValueError("Invalid audit limit.")
    if any(value is not None and value.utcoffset() is None for value in (query.start, query.end)):
        raise ValueError("Audit time requires a UTC offset.")
    if query.start is not None and query.end is not None and query.start >= query.end:
        raise ValueError("Invalid audit time range.")
    with service._operation(
        integration_id, Permission.SECRET_AUDIT, "credential.audit.read"
    ) as context:
        filters = (
            str(query.workload_id) if query.workload_id else None,
            query.action,
            query.outcome,
            query.request_id,
            query.correlation_id,
            query.start,
            query.end,
        )
        scope = (
            "credential-audit",
            str(context.tenant_id),
            context.product_id,
            str(integration_id),
            context.actor_id,
            "SECRET_AUDIT",
            "sequence:desc",
            *filters,
        )
        before = read_cursor(query.before, scope) if query.before is not None else None
        with service.repository._connection() as db:
            rows = db.execute(
                CREDENTIAL_AUDIT_SQL,
                (
                    str(context.tenant_id),
                    context.product_id,
                    str(integration_id),
                    str(integration_id),
                    *(value for item in filters for value in (item, item)),
                    before,
                    before,
                    query.limit + 1,
                ),
            ).fetchall()
        events = [SecretAccessEvent.model_validate(row[0]) for row in rows[: query.limit]]
        return events, issue_cursor(events[-1].id, scope) if len(rows) > query.limit else None
