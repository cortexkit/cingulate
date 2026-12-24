-- Marks the cards with signed permissions behind an option or a section, so that
-- a search for a waiting permission needn't read every open card. Every app may
-- read such a card, so the change log doesn't need the mark.
ALTER TABLE elicitation_records ADD COLUMN option_grants INTEGER NOT NULL DEFAULT 0;
