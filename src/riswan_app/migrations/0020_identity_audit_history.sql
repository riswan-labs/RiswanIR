ALTER TABLE riswan_auth.authentication_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE riswan_auth.authentication_events FORCE ROW LEVEL SECURITY;
CREATE POLICY identity_audit_write ON riswan_auth.authentication_events
    FOR INSERT TO riswan_identity_runtime WITH CHECK (true);
CREATE POLICY identity_audit_self_read ON riswan_auth.authentication_events USING (
    current_user = 'riswan_identity_audit_runtime'
    AND actor_id = NULLIF(current_setting('riswan.identity_audit_actor', true), '')
);
DO $roles$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'riswan_identity_audit_runtime') THEN
        GRANT USAGE ON SCHEMA riswan_auth TO riswan_identity_audit_runtime;
        GRANT SELECT (ordinal, event_type, actor_id, identity_type, method, mfa, request_id, outcome, occurred)
            ON riswan_auth.authentication_events TO riswan_identity_audit_runtime;
    END IF;
END;
$roles$;
CREATE INDEX authentication_events_actor_history
    ON riswan_auth.authentication_events (actor_id, ordinal DESC) WHERE actor_id IS NOT NULL;
