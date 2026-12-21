-- Trimming the audit log's archived prefix. A trimmed tenant keeps its anchor: the
-- last row removed, so the rows that remain verify from it, and where the removed rows
-- were archived. An anchor only moves forward and is never deleted.
CREATE TABLE IF NOT EXISTS contextos_audit_anchor (
    tenant_id   TEXT        PRIMARY KEY,
    sequence    BIGINT      NOT NULL CHECK (sequence > 0),
    record_hash TEXT        NOT NULL,
    body        TEXT        NOT NULL,
    reference   TEXT        NOT NULL,
    trimmed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION contextos_audit_anchor_forward() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.tenant_id = OLD.tenant_id AND NEW.sequence > OLD.sequence THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'contextos_audit_anchor only moves forward';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS contextos_audit_anchor_no_rewind ON contextos_audit_anchor;
CREATE TRIGGER contextos_audit_anchor_no_rewind
    BEFORE UPDATE OR DELETE ON contextos_audit_anchor
    FOR EACH ROW EXECUTE FUNCTION contextos_audit_anchor_forward();

-- Rows stay append-only. A row may be deleted only by a trim (the transaction names
-- its tenant in `contextos.audit_trim`) and only at or below that tenant's anchor.
CREATE OR REPLACE FUNCTION contextos_audit_log_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('contextos.audit_trim', true) = OLD.tenant_id
       AND OLD.sequence <= (SELECT sequence FROM contextos_audit_anchor WHERE tenant_id = OLD.tenant_id) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'contextos_audit_log is append-only';
END;
$$ LANGUAGE plpgsql;
