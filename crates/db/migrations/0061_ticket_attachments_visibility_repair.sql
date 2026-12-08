-- Repair visibility for any ticket attachment referenced by at least one public (non-internal) message
UPDATE ticket_attachments ta
SET is_internal = false
WHERE ta.is_internal = true
  AND EXISTS (
      SELECT 1
      FROM ticket_messages tm
      CROSS JOIN LATERAL jsonb_array_elements(
          CASE
              WHEN jsonb_typeof(tm.attachments) = 'array' THEN tm.attachments
              ELSE '[]'::jsonb
          END
      ) AS att
      WHERE tm.ticket_id = ta.ticket_id
        AND tm.internal = false
        AND substring((att->>'url') FROM '([^/]+)$') = ta.filename
  );
