"""Check static dependencies across the shipped platform packages."""

import ast
import re
from importlib.util import resolve_name
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"
Roots = ("riswan_platform", "riswan_security_data", "riswan_ir", "riswan_app")
ENTRYPOINTS = {
    "riswan_ir.__main__",
    "riswan_ir.connectors.cli",
    "riswan_ir.evidence.cli",
    "riswan_ir.detection.cli",
}
PURE_DOMAINS = {
    "models",
    "investigation",
    "normalization",
    "correlation",
    "detection",
    "risk",
    "memory",
    "knowledge_graph",
    "response",
}
ADAPTERS = {
    "riswan_ir.correlation.temporal.repository",
    "riswan_ir.knowledge_graph.repository",
    "riswan_ir.risk.repository",
    "riswan_ir.risk.reassessment",
    "riswan_ir.memory.repository",
    "riswan_ir.memory.ingestion",
    "riswan_ir.memory.intelligence",
}


def pure(module):
    parts = module.split(".")
    return (
        len(parts) >= 2
        and parts[0] == "riswan_ir"
        and parts[1] in PURE_DOMAINS
        and module not in ADAPTERS | ENTRYPOINTS
    )


def sources():
    return {
        ".".join(path.relative_to(SRC).with_suffix("").parts).removesuffix(".__init__"): path
        for root in sorted({*Roots, *(path.name for path in SRC.glob("riswan_*") if path.is_dir())})
        for path in (SRC / root).rglob("*.py")
    }


def dependencies(path, module):
    package = module if path.name == "__init__.py" else module.rpartition(".")[0]
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (part.name for part in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                base = resolve_name("." * node.level + base, package)
            yield base
            for part in node.names:
                yield f"{base}.{part.name}"


def test_shared_packages_and_domain_have_one_way_dependencies():
    failures = []
    for name, path in sources().items():
        root = name.split(".")[0]
        for target in dependencies(path, name):
            target_root = target.split(".")[0]
            if root == "riswan_platform" and (
                target_root.startswith("riswan_")
                and target_root != root
                or target_root in {"sqlite3", "sentinelforge"}
            ):
                failures.append((name, target))
            if root == "riswan_security_data" and target_root in {
                "riswan_ir",
                "riswan_app",
                "sqlite3",
            }:
                failures.append((name, target))
            if (
                root == "riswan_ir"
                and name not in ENTRYPOINTS
                and (
                    target_root == "sentinelforge"
                    or (
                        target_root.startswith("riswan_")
                        and target_root not in {root, "riswan_platform", "riswan_security_data"}
                    )
                )
            ):
                failures.append((name, target))
            if root == "riswan_ir" and target.startswith("riswan_ir.storage.sqlite"):
                failures.append((name, target))
            if pure(name) and (target_root == "sqlite3" or target.startswith("riswan_ir.storage")):
                failures.append((name, target))
    assert failures == []


def test_module_dependency_graph_has_no_cycles():
    files = sources()
    graph = {
        name: {target for target in dependencies(path, name) if target in files and target != name}
        for name, path in files.items()
    }
    stack = []
    active = set()
    done = set()

    def visit(module):
        if module in active:
            raise AssertionError(" -> ".join([*stack, module]))
        if module in done:
            return
        active.add(module)
        stack.append(module)
        for dependency in sorted(graph[module]):
            visit(dependency)
        stack.pop()
        active.remove(module)
        done.add(module)

    for module in graph:
        visit(module)


def test_collection_and_pure_domain_do_not_access_owned_tables_directly():
    sql_methods = {"execute", "executemany", "executescript"}
    for module, path in sources().items():
        if not (pure(module) or module.startswith("riswan_ir.ingestion")):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in sql_methods:
                continue
            assert (
                module.startswith("riswan_ir.ingestion")
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "BEGIN IMMEDIATE"
            ), (module, node.lineno)


def test_table_writes_stay_with_the_owners():
    statements = {}
    owners = {
        "riswan_control.authorization_snapshots": "riswan_app.authorization_repository",
        "riswan_control.authorization_audit_events": "riswan_app.authorization_repository",
        "riswan_control.organizations": "riswan_app.tenancy",
        "riswan_control.tenants": "riswan_app.tenancy",
        "riswan_control.organization_memberships": "riswan_app.tenancy",
        "riswan_control.organization_invitations": "riswan_app.tenancy",
        "riswan_control.organization_audit_events": "riswan_app.tenancy",
        "riswan_control.credential_bindings": "riswan_app.registered_credentials",
        "riswan_control.credential_leases": "riswan_app.registered_credentials",
        "riswan_control.secret_provider_bindings": "riswan_app.secrets",
        "riswan_control.secret_metadata": "riswan_app.secrets",
        "riswan_control.secret_versions": "riswan_app.secrets",
        "riswan_control.secret_rotations": "riswan_app.secrets",
        "riswan_control.secret_consumer_policies": "riswan_app.secrets",
        "riswan_control.secret_access_events": "riswan_app.secrets",
        "riswan_auth.identities": "riswan_app.identity_repository",
        "riswan_auth.identity_provider_links": "riswan_app.identity_repository",
        "riswan_auth.identity_sessions": "riswan_app.identity_repository",
        "riswan_auth.identity_status_history": "riswan_app.identity_repository",
        "riswan_auth.authentication_events": "riswan_app.identity_repository",
        "riswan_data.collection_integrations": "riswan_app.postgres_collections",
        "riswan_data.collection_progress": "riswan_app.postgres_collections",
        "riswan_data.collection_observations": "riswan_app.postgres_collections",
        "riswan_data.collection_runs": "riswan_app.postgres_collections",
        "riswan_data.collection_lifecycle_audit": "riswan_app.postgres_collections",
        "riswan_data.collection_registration_audit": "riswan_app.postgres_collections",
        "riswan_data.protected_objects": "riswan_app.postgres_objects",
        "riswan_data.protected_object_audit": "riswan_app.postgres_objects",
        "riswan_data.investigation_ownership": "riswan_app.postgres_case_ownership",
        "riswan_data.investigations": "riswan_app.postgres_cases",
        "riswan_data.investigation_events": "riswan_app.postgres_events",
        "riswan_data.case_graph_snapshots": "riswan_app.postgres_graphs",
        "riswan_data.case_graph_nodes": "riswan_app.postgres_graphs",
        "riswan_data.case_graph_edges": "riswan_app.postgres_graphs",
        "riswan_data.case_temporal_snapshots": "riswan_app.postgres_intelligence",
        "riswan_data.case_risk_assessments": "riswan_app.postgres_intelligence",
        "riswan_data.case_memory_history": "riswan_app.postgres_memory",
        "riswan_data.case_memory_snapshots": "riswan_app.postgres_intelligence",
        "riswan_data.case_raw_evidence": "riswan_app.postgres_security_data",
        "riswan_data.case_evidence_receipts": "riswan_app.postgres_security_data",
        "riswan_data.case_evidence_transformations": "riswan_app.postgres_security_data",
        "riswan_data.case_custody": "riswan_app.postgres_security_data",
        "riswan_data.case_findings": "riswan_app.postgres_security_data",
        "riswan_data.investigation_legal_holds": "riswan_app.postgres_cases",
        "riswan_data.investigation_hold_audit": "riswan_app.postgres_cases",
        "riswan_data.investigation_memory_removals": "riswan_app.postgres_cases",
    }
    identifier = r"((?:\w+\.)?\w+)"
    migrations = (SRC / "riswan_app" / "migrations").glob("*.sql")
    migrated_tables = {
        table
        for path in migrations
        for table in re.findall(
            r"CREATE TABLE(?: IF NOT EXISTS)? " + identifier, path.read_text(encoding="utf-8"), re.I
        )
    }
    assert migrated_tables == owners.keys()
    for module, path in sources().items():
        # Values are assembled from source literals. This intentionally checks static SQL.
        values = [
            node.value
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        statements[module] = values
        for value in values:
            for table in re.findall(r"CREATE TABLE IF NOT EXISTS " + identifier, value, re.I):
                assert table not in owners
                owners[table] = module
    assert {"investigations", "raw_evidence", "risk_assessments", "memory_records"} <= owners.keys()
    for module, values in statements.items():
        for value in values:
            for table in re.findall(
                r"\b(?:INSERT(?: OR IGNORE)? INTO|UPDATE|DELETE FROM) (\w+)", value, re.I
            ):
                if table in owners:
                    assert owners[table] == module, (table, module)
