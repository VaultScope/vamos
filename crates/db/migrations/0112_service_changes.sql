-- Tells the API about every change that a customer sees on a service, wherever it comes from: a job,
-- billing, staff or the customer. The API passes it on to their open dashboards.
CREATE FUNCTION notify_service_change() RETURNS trigger AS $$
DECLARE
    s RECORD;
BEGIN
    IF TG_OP = 'DELETE' THEN s := OLD; ELSE s := NEW; END IF;
    PERFORM pg_notify('service_change', json_build_object('customer', s.customer_id, 'service', s.id)::text);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER service_added_or_removed AFTER INSERT OR DELETE ON services
    FOR EACH ROW EXECUTE FUNCTION notify_service_change();
CREATE TRIGGER service_changed AFTER UPDATE ON services
    FOR EACH ROW WHEN (
        (OLD.status, OLD.name, OLD.ip, OLD.hostname, OLD.provider_resource_id, OLD.order_state, OLD.lifecycle_state, OLD.cancel_at_period_end, OLD.next_due, OLD.price, OLD.product_id, OLD.ocd_group_id, OLD.customer_id, OLD.config)
        IS DISTINCT FROM
        (NEW.status, NEW.name, NEW.ip, NEW.hostname, NEW.provider_resource_id, NEW.order_state, NEW.lifecycle_state, NEW.cancel_at_period_end, NEW.next_due, NEW.price, NEW.product_id, NEW.ocd_group_id, NEW.customer_id, NEW.config)
    ) EXECUTE FUNCTION notify_service_change();

-- What is being done to a server is a job.
CREATE FUNCTION notify_service_job() RETURNS trigger AS $$
BEGIN
    PERFORM pg_notify('service_change', json_build_object('customer', customer_id, 'service', id)::text) FROM services WHERE id = NEW.service_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER service_job_added AFTER INSERT ON jobs
    FOR EACH ROW WHEN (NEW.service_id IS NOT NULL) EXECUTE FUNCTION notify_service_job();
CREATE TRIGGER service_job_changed AFTER UPDATE ON jobs
    FOR EACH ROW WHEN (NEW.service_id IS NOT NULL AND OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION notify_service_job();
