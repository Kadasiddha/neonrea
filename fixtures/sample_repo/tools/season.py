"""Invented fixture helper: name the season for a month number."""


def season(month: int) -> str:
    return ("winter", "spring", "summer", "autumn")[(month % 12) // 3]
