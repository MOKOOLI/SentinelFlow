"""Input validation for imported support-ticket CSV files."""
from __future__ import annotations

import pandas as pd

REQUIRED_COLUMNS = {"ticket_id", "customer", "channel", "subject", "message"}
MAX_TICKETS = 500
MAX_FIELD_LENGTHS = {
    "ticket_id": 80,
    "customer": 160,
    "channel": 60,
    "subject": 300,
    "message": 5000,
}


def validate_ticket_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Validate and normalize an imported ticket table before creating Ticket objects."""
    if frame.empty:
        raise ValueError("CSV contains no ticket rows.")
    missing = REQUIRED_COLUMNS - set(frame.columns)
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(sorted(missing)))
    if len(frame) > MAX_TICKETS:
        raise ValueError(f"CSV contains more than the {MAX_TICKETS}-ticket demo limit.")

    clean = frame.copy()
    for column in REQUIRED_COLUMNS:
        clean[column] = clean[column].fillna("").astype(str).str.strip()
        if (clean[column] == "").any():
            raise ValueError(f"Required field '{column}' cannot be blank.")
        if (clean[column].str.len() > MAX_FIELD_LENGTHS[column]).any():
            raise ValueError(f"Field '{column}' exceeds {MAX_FIELD_LENGTHS[column]} characters.")

    if clean["ticket_id"].duplicated().any():
        duplicates = clean.loc[clean["ticket_id"].duplicated(keep=False), "ticket_id"].unique()
        raise ValueError("Duplicate ticket_id values: " + ", ".join(duplicates[:5]))

    if "status" not in clean.columns:
        clean["status"] = "Open"
    else:
        clean["status"] = clean["status"].fillna("").astype(str).str.strip().replace("", "Open")
        clean.loc[~clean["status"].isin({"Open", "Approved", "Escalated"}), "status"] = "Open"
    return clean
