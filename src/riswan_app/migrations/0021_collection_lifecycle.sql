CREATE TABLE riswan_data.collection_lifecycle_audit (
    audit_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    product_id text NOT NULL,
    integration_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    enabled boolean NOT NULL,
    reason text NOT NULL CHECK (reason IN ('operator_request', 'maintenance')),
    request_id text NOT NULL,
    correlation_id text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, product_id, integration_id)
        REFERENCES riswan_data.collection_integrations
);
ALTER TABLE riswan_data.collection_lifecycle_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE riswan_data.collection_lifecycle_audit FORCE ROW LEVEL SECURITY;

-- Only the definer can use these policies. The runtime retains no UPDATE grant.
CREATE POLICY collection_lifecycle_scope ON riswan_data.collection_integrations
    USING (
        current_user <> session_user
        AND current_user = pg_get_userbyid((SELECT relowner FROM pg_class
            WHERE oid = 'riswan_data.collection_integrations'::regclass))
        AND tenant_id = NULLIF(current_setting('riswan.tenant_id', true), '')::uuid
        AND product_id = current_setting('riswan.product_id', true)
        AND integration_id = NULLIF(current_setting('riswan.lifecycle_integration', true), '')::uuid
    );
CREATE POLICY collection_lifecycle_audit_insert ON riswan_data.collection_lifecycle_audit
    FOR INSERT WITH CHECK (
        current_user <> session_user
        AND tenant_id = NULLIF(current_setting('riswan.tenant_id', true), '')::uuid
        AND product_id = current_setting('riswan.product_id', true)
        AND integration_id = NULLIF(current_setting('riswan.lifecycle_integration', true), '')::uuid
        AND actor_id = NULLIF(current_setting('riswan.audit_actor', true), '')::uuid
        AND request_id = current_setting('riswan.audit_request', true)
        AND correlation_id = current_setting('riswan.audit_correlation', true)
    );
CREATE FUNCTION riswan_control.change_collection_enablement(target uuid, desired boolean, reason_code text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    tenant uuid := NULLIF(current_setting('riswan.control_tenant', true), '')::uuid;
    product constant text := 'ir';
    actor uuid := NULLIF(current_setting('riswan.control_actor', true), '')::uuid;
    request text := NULLIF(current_setting('riswan.audit_request', true), '');
    correlation text := NULLIF(current_setting('riswan.audit_correlation', true), '');
    previous boolean;
BEGIN
    IF tenant IS NULL OR actor IS NULL
       OR request IS NULL OR correlation IS NULL OR desired IS NULL
       OR reason_code IS NULL OR reason_code NOT IN ('operator_request', 'maintenance') THEN
        RAISE insufficient_privilege;
    END IF;
    PERFORM set_config('riswan.tenant_id', tenant::text, true);
    PERFORM set_config('riswan.product_id', product, true);
    PERFORM set_config('riswan.audit_actor', actor::text, true);
    PERFORM set_config('riswan.lifecycle_integration', target::text, true);
    PERFORM pg_advisory_xact_lock(hashtextextended(target::text, 796016));
    SELECT i.enabled INTO previous FROM riswan_data.collection_integrations i
        WHERE (i.tenant_id, i.product_id, i.integration_id) = (tenant, product, target);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF previous IS DISTINCT FROM desired THEN
        UPDATE riswan_data.collection_integrations i SET enabled = desired
            WHERE (i.tenant_id, i.product_id, i.integration_id) = (tenant, product, target);
        INSERT INTO riswan_data.collection_lifecycle_audit
            (tenant_id, product_id, integration_id, actor_id, enabled, reason, request_id, correlation_id)
        VALUES (tenant, product, target, actor, desired, reason_code, request, correlation);
    END IF;
    RETURN true;
END;
$fn$;
REVOKE ALL ON FUNCTION riswan_control.change_collection_enablement(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION riswan_control.change_collection_enablement(uuid, boolean, text) TO riswan_control_runtime;
