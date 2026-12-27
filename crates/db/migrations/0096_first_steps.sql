-- "First steps" in the dashboard. They stand there for a month, unless the customer hides them:
-- those of the account here, those of a service with the service.
ALTER TABLE customers ADD COLUMN first_steps_hidden_at TIMESTAMPTZ;
ALTER TABLE services ADD COLUMN first_steps_hidden_at TIMESTAMPTZ;
