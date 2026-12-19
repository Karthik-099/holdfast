-- Everyone who has ever owned a finding, so clearing or handing off the owner field cannot turn an owner into
-- an independent approver of their own risk exception. A trigger keeps it whatever code path changes the owner.
ALTER TABLE findings ADD COLUMN past_owners text[] NOT NULL DEFAULT '{}';

CREATE FUNCTION hf_finding_past_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.owner <> '' AND NEW.owner IS DISTINCT FROM OLD.owner AND NOT OLD.owner = ANY (NEW.past_owners) THEN
    NEW.past_owners := array_append(NEW.past_owners, OLD.owner);
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER finding_past_owner BEFORE UPDATE OF owner ON findings
  FOR EACH ROW EXECUTE FUNCTION hf_finding_past_owner();
