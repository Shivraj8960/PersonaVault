ALTER TABLE profile_share_grants
    ADD COLUMN selected_fields INTEGER NOT NULL DEFAULT 1
        CHECK (selected_fields BETWEEN 1 AND 511);
