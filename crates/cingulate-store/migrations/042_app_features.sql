-- The card features that each of the person's apps named last. A module asks for
-- them before it files a newer kind of card, which an older app wouldn't show.
CREATE TABLE app_features (
    -- The fingerprint of a paired device, or 'this_computer' for the app on this one.
    device TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('desktop','phone','other_computer')),
    -- A JSON array of names, sorted.
    features_json TEXT NOT NULL,
    seen_at_ms INTEGER NOT NULL
);
