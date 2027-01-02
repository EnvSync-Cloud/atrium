-- Record only. database.Migrate applies the same change.
ALTER TABLE organizations ADD COLUMN deleted_at DATETIME;
