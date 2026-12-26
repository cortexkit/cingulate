-- The hub may already have the same permission signed by another device.
-- Keep the digest of the original answer even when its container changes.
-- Older rows may already have changed, so their original digest isn't known.
ALTER TABLE grant_card_outbox ADD COLUMN answered_sha256 TEXT;
