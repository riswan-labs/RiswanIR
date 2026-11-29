ALTER TABLE riswan_auth.authentication_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE riswan_auth.authentication_events FORCE ROW LEVEL SECURITY;
CREATE POLICY identity_audit_write ON riswan_auth.authentication_events
    FOR INSERT TO riswan_identity_runtime WITH CHECK (true);
CREATE POLICY identity_audit_self_read ON riswan_auth.authentication_events
    FOR SELECT TO riswan_identity_runtime USING (
        actor_id = NULLIF(current_setting('riswan.identity_audit_actor', true), '')
    );
GRANT SELECT (ordinal, event_type, actor_id, identity_type, method, mfa, request_id, outcome, occurred)
    ON riswan_auth.authentication_events TO riswan_identity_runtime;
CREATE INDEX authentication_events_actor_history
    ON riswan_auth.authentication_events (actor_id, ordinal DESC) WHERE actor_id IS NOT NULL;
