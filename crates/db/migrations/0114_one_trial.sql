-- Whether a customer had a free trial. The service forgets that it was one as soon as it is paid,
-- and it may go to another account, so it says nothing about who may have another trial.
ALTER TABLE customers ADD COLUMN had_trial BOOLEAN NOT NULL DEFAULT false;
UPDATE customers c SET had_trial = true
 WHERE EXISTS (SELECT 1 FROM services s WHERE s.customer_id = c.id AND s.is_trial)
    OR EXISTS (SELECT 1 FROM jobs j WHERE j.customer_id = c.id AND j.request_payload #>> '{extra,is_trial}' = 'true');
